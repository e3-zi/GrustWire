use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=bpf/grustwire.bpf.c");
    println!("cargo:rustc-check-cfg=cfg(bpf_available)");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let obj = out_dir.join("grustwire.bpf.o");
    let clang = env::var("CLANG").unwrap_or_else(|_| "clang".to_string());

    let mut include_multiarch = None;
    if let Ok(out) = Command::new("gcc").arg("-print-multiarch").output() {
        if out.status.success() {
            let triple = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !triple.is_empty() {
                include_multiarch = Some(format!("/usr/include/{triple}"));
            }
        }
    }

    let mut cmd = Command::new(&clang);
    cmd.args(["-target", "bpf", "-O2", "-g", "-Wall", "-c", "bpf/grustwire.bpf.c", "-o"])
        .arg(&obj);
    if let Some(inc) = include_multiarch {
        cmd.arg(format!("-I{inc}"));
    }

    match cmd.status() {
        Ok(status) if status.success() => {
            println!("cargo:rustc-cfg=bpf_available");
        }
        _ => {
            println!("cargo:warning=clang BPF compilation unavailable; eBPF collector disabled (procfs fallback)");
        }
    }
}
