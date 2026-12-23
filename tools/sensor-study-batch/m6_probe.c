// SPDX-License-Identifier: Apache-2.0
//
// docs/24 measurement M6's probe: one open of argv[2] through one syscall ABI,
// named by argv[1] (native | i386 | x32), then one line on stdout:
//
//   m6: <abi> res=<descriptor or -errno> [read '<first bytes>']
//
// Why a static binary with no libc: under `aisme run --trap-openat` the
// supervisor refuses directory opens (docs/24 point 45), so Python cannot even
// import its own standard library there, and a dynamic loader's opens are
// trapped too. With no loader and no libc, the only opens this process makes
// are the one being measured. Built by build_m6_probe.sh, which embeds it in
// m6_compat_syscalls.sh. x86-64 only, like the ABIs it measures.

#define SYS_read 0
#define SYS_write 1
#define SYS_openat 257
#define SYS_exit 60
#define X32_SYSCALL_BIT 0x40000000L
#define AT_FDCWD -100
#define I386_OPEN 5

static long sys4(long n, long a, long b, long c, long d) {
    register long r10 __asm__("r10") = d;
    long r;
    __asm__ volatile("syscall"
                     : "=a"(r)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10)
                     : "rcx", "r11", "memory");
    return r;
}

// i386 open(path, O_RDONLY) through int 0x80. Its pointer arguments are
// truncated to 32 bits, so the path must live below 4 GiB: argv is on the
// stack, far above, so cmain copies it into `low`, which a non-PIE static
// binary places in .bss below 4 GiB (measured: from argv, the open returned
// -EFAULT). rbx is callee-saved, so it is pushed around the call; int 0x80
// zeroes r8-r11 on x86-64, so they are declared clobbered.
static long i386_open(const char *path) {
    int r;
    __asm__ volatile("push %%rbx\n\t"
                     "mov %%esi, %%ebx\n\t"
                     "xor %%ecx, %%ecx\n\t"
                     "xor %%edx, %%edx\n\t"
                     "mov $5, %%eax\n\t"
                     "int $0x80\n\t"
                     "pop %%rbx"
                     : "=a"(r)
                     : "S"((unsigned int)(unsigned long)path)
                     : "rcx", "rdx", "r8", "r9", "r10", "r11", "memory");
    return r;
}

static unsigned long len(const char *s) {
    unsigned long n = 0;
    while (s[n]) n++;
    return n;
}

static void out(const char *s, unsigned long n) { sys4(SYS_write, 1, (long)s, (long)n, 0); }
static void outs(const char *s) { out(s, len(s)); }

static void outn(long v) {
    char b[24];
    int i = 23;
    int neg = v < 0;
    unsigned long u = neg ? (unsigned long)-v : (unsigned long)v;
    b[i] = 0;
    do { b[--i] = (char)('0' + u % 10); u /= 10; } while (u);
    if (neg) b[--i] = '-';
    outs(b + i);
}

static int eq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

static char low[4096];

void cmain(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    long res;
    if (argc < 3) {
        outs("usage: m6-probe native|i386|x32 <path>\n");
        sys4(SYS_exit, 2, 0, 0, 0);
    }
    if (eq(argv[1], "native"))
        res = sys4(SYS_openat, AT_FDCWD, (long)argv[2], 0, 0);
    else if (eq(argv[1], "x32"))
        res = sys4(X32_SYSCALL_BIT | SYS_openat, AT_FDCWD, (long)argv[2], 0, 0);
    else {
        unsigned long n = len(argv[2]);
        if (n >= sizeof low) n = sizeof low - 1;
        for (unsigned long i = 0; i < n; i++) low[i] = argv[2][i];
        low[n] = 0;
        res = i386_open(low);
    }
    outs("m6: ");
    outs(argv[1]);
    outs(" res=");
    outn(res);
    if (res >= 0) {
        char buf[16];
        long n = sys4(SYS_read, res, (long)buf, sizeof buf, 0);
        outs(" read '");
        for (long i = 0; i < n; i++)
            if (buf[i] >= ' ' && buf[i] < 127) out(&buf[i], 1);
        outs("'");
    }
    outs("\n");
    sys4(SYS_exit, 0, 0, 0, 0);
}

// The entry point: hand the initial stack (argc, argv) to cmain, aligned.
__asm__(".global _start\n"
        "_start:\n\t"
        "mov %rsp, %rdi\n\t"
        "and $-16, %rsp\n\t"
        "call cmain\n\t"
        "hlt\n");
