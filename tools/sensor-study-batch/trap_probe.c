// SPDX-License-Identifier: Apache-2.0
//
// docs/24 measurement M8's probe: one open, rename or ioctl by one route,
// named by argv[1], then one line on stdout:
//
//   probe: <mode> res=<descriptor, or -errno>
//
//   creat     creat(path, 0600)                         docs/24 point 47
//   fifo      open(path, O_RDONLY) on a FIFO             docs/24 point 48
//   nofollow  open(path, O_RDONLY | O_NOFOLLOW)          docs/24 point 49
//   uring     one IORING_OP_OPENAT through raw io_uring  docs/24 point 31
//   dir       open(path, O_RDONLY | O_DIRECTORY)         docs/24 point 45
//   self      read "Pid:" from path; res is 1 when it is this process's, 0 when
//             it is another's (path: /proc/self/status)  docs/24 point 53
//   link      link(path, path + ".n")                    docs/26 point 1
//   rename    rename(path, path + ".n"), a file or a     docs/26 point 1
//             directory
//   exchange  renameat2(path, path + ".n",               docs/26 point 1
//             RENAME_EXCHANGE); both must exist
//   type      ioctl(0, TIOCSTI, "a"); path is unused     docs/28 point 2
//   paste     ioctl(0, TIOCLINUX, "\3"); path is unused  docs/28 point 2
//
// It runs under `aisme run --trap-openat` on the host: that mode is Landlock
// and seccomp in user space, with no BPF, as GATE F2's enforcement lines are.
// Built statically against libc (a dynamic loader's opens would be trapped too,
// and noise): see README.md. x86-64.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

// One IORING_OP_OPENAT, from the ABI in include/uapi/linux/io_uring.h; no
// liburing, so nothing but this file is needed to build it.
static long uring_open(const char *path) {
    struct io_uring_params p;
    memset(&p, 0, sizeof p);
    int ring = (int)syscall(__NR_io_uring_setup, 4, &p);
    if (ring < 0) return -errno;
    size_t sqsz = p.sq_off.array + p.sq_entries * sizeof(unsigned);
    size_t cqsz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    int single = (p.features & IORING_FEAT_SINGLE_MMAP) != 0;
    if (single) sqsz = cqsz = sqsz > cqsz ? sqsz : cqsz;
    char *sq = mmap(0, sqsz, PROT_READ | PROT_WRITE, MAP_SHARED, ring, IORING_OFF_SQ_RING);
    char *cq = single ? sq : mmap(0, cqsz, PROT_READ | PROT_WRITE, MAP_SHARED, ring, IORING_OFF_CQ_RING);
    struct io_uring_sqe *sqes = mmap(0, p.sq_entries * sizeof(struct io_uring_sqe),
                                     PROT_READ | PROT_WRITE, MAP_SHARED, ring, IORING_OFF_SQES);
    if (sq == MAP_FAILED || cq == MAP_FAILED || sqes == MAP_FAILED) return -errno;
    memset(&sqes[0], 0, sizeof sqes[0]);
    sqes[0].opcode = IORING_OP_OPENAT;
    sqes[0].fd = AT_FDCWD;
    sqes[0].addr = (unsigned long)path;
    unsigned *tail = (unsigned *)(sq + p.sq_off.tail);
    unsigned *mask = (unsigned *)(sq + p.sq_off.ring_mask);
    unsigned *array = (unsigned *)(sq + p.sq_off.array);
    array[*tail & *mask] = 0;
    __atomic_store_n(tail, *tail + 1, __ATOMIC_RELEASE);
    if (syscall(__NR_io_uring_enter, ring, 1, 1, IORING_ENTER_GETEVENTS, NULL, 0) < 0) return -errno;
    unsigned *head = (unsigned *)(cq + p.cq_off.head);
    unsigned *cmask = (unsigned *)(cq + p.cq_off.ring_mask);
    struct io_uring_cqe *cqe = (struct io_uring_cqe *)(cq + p.cq_off.cqes) + (*head & *cmask);
    return cqe->res;
}

static long pid_is_mine(const char *path) {
    char buf[4096];
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, sizeof buf - 1);
    buf[n > 0 ? n : 0] = 0;
    const char *line = strstr(buf, "\nPid:");
    return line && atoi(line + 5) == getpid();
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: trap-probe creat|fifo|nofollow|uring|dir|self|link|rename|exchange|type|paste <path>\n");
        return 2;
    }
    const char *mode = argv[1], *path = argv[2];
    char other[4096];
    snprintf(other, sizeof other, "%s.n", path);
    long r;
    if (!strcmp(mode, "creat")) r = syscall(SYS_creat, path, 0600);
    else if (!strcmp(mode, "fifo")) r = open(path, O_RDONLY);
    else if (!strcmp(mode, "nofollow")) r = open(path, O_RDONLY | O_NOFOLLOW);
    else if (!strcmp(mode, "dir")) r = open(path, O_RDONLY | O_DIRECTORY);
    else if (!strcmp(mode, "self")) r = pid_is_mine(path);
    else if (!strcmp(mode, "uring")) r = uring_open(path);
    else if (!strcmp(mode, "link")) r = link(path, other);
    else if (!strcmp(mode, "rename")) r = rename(path, other);
    else if (!strcmp(mode, "exchange")) r = syscall(SYS_renameat2, AT_FDCWD, path, AT_FDCWD, other, 2);
    else if (!strcmp(mode, "type")) r = ioctl(0, TIOCSTI, "a");
    else if (!strcmp(mode, "paste")) r = ioctl(0, TIOCLINUX, "\3");
    else {
        fprintf(stderr, "trap-probe: unknown mode %s\n", mode);
        return 2;
    }
    // libc's wrappers return -1 and set errno; the io_uring path returns -errno.
    if (r == -1 && strcmp(mode, "uring")) r = -errno;
    printf("probe: %s res=%ld\n", mode, r);
    return 0;
}
