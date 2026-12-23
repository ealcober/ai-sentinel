// SPDX-License-Identifier: Apache-2.0
//! Parses one BPF object with two aya-obj versions and prints each outcome with
//! its full error chain. `Object::parse` reads the ELF and its BTF and makes no
//! bpf(2) call, so this runs on a host without touching the kernel (I-12).
//!
//! It answers docs/23 point 16: whether the error behind F2.WS.04's blocker,
//! `unexpected BTF type id 45`, belongs to aya-obj 0.3.0 or to the object.

fn report(version: &str, result: Result<Vec<String>, Box<dyn std::error::Error>>) {
    match result {
        Ok(maps) => println!("aya-obj {version}: parsed, {} map(s): {maps:?}", maps.len()),
        Err(e) => {
            // The whole chain: a wrapper's message alone named the wrong cause once
            // (STATE, the F2.WS.04 blocker).
            let mut line = format!("aya-obj {version}: ERROR {e}");
            let mut cause = e.source();
            while let Some(c) = cause {
                line.push_str(&format!(" <- {c}"));
                cause = c.source();
            }
            println!("{line}");
        }
    }
}

fn main() {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: m3-parse <bpf-object>");
        std::process::exit(2);
    };
    let data = match std::fs::read(&path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("m3-parse: cannot read {path}: {e}");
            std::process::exit(2);
        }
    };
    report(
        "0.3.0",
        old::Object::parse(&data)
            .map(|o| o.maps.keys().cloned().collect())
            .map_err(Into::into),
    );
    report(
        "0.6.0",
        new::Object::parse(&data)
            .map(|o| o.maps.keys().cloned().collect())
            .map_err(Into::into),
    );
}
