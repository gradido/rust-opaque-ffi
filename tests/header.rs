//! The header and `src/abi.rs` name the same constants with the same values.
//!
//! Needs a C compiler: `$CC`, else `cc`. Without one the test says so and passes.

use std::process::Command;

fn c_constants() -> Option<Vec<(String, i64)>> {
    let root = env!("CARGO_MANIFEST_DIR");
    let out = std::env::temp_dir().join(format!("ropq_constants_{}", std::process::id()));
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
    let status = Command::new(&cc)
        .args(["-std=c11", "-Wall", "-Werror", "-I"])
        .arg(format!("{root}/include"))
        .arg(format!("{root}/tests/c/constants.c"))
        .arg("-o")
        .arg(&out)
        .status()
        .ok()?;
    assert!(status.success(), "{cc} could not compile tests/c/constants.c");
    let output = Command::new(&out).output().expect("run constants");
    let _ = std::fs::remove_file(&out);
    let lines = String::from_utf8(output.stdout).unwrap();
    Some(
        lines
            .lines()
            .map(|line| {
                let (name, value) = line.split_once(' ').unwrap();
                (name.to_owned(), value.parse().unwrap())
            })
            .collect(),
    )
}

#[test]
fn rust_and_c_agree_on_every_constant() {
    let Some(c) = c_constants() else {
        eprintln!("no C compiler found; constants not checked");
        return;
    };
    macro_rules! rust {
        ($($name:ident),* $(,)?) => { vec![$((stringify!($name).to_owned(), rust_opaque_ffi::abi::$name as i64)),*] };
    }
    let rust: Vec<(String, i64)> = rust![
        ROPQ_ABI_VERSION,
        ROPQ_OK,
        ROPQ_ERR_INVALID_ARGUMENT,
        ROPQ_ERR_MESSAGE,
        ROPQ_ERR_NO_MEMORY,
        ROPQ_ERR_STORED,
        ROPQ_ERR_REFUSED,
        ROPQ_ERR_INTERNAL,
        ROPQ_ERR_PANIC,
        ROPQ_SERVER_SETUP_BYTES,
        ROPQ_SERVER_PUBLIC_KEY_BYTES,
        ROPQ_RECORD_BYTES,
        ROPQ_REGISTER_REQUEST_BYTES,
        ROPQ_REGISTER_RESPONSE_BYTES,
        ROPQ_LOGIN_REQUEST_BYTES,
        ROPQ_LOGIN_RESPONSE_BYTES,
        ROPQ_LOGIN_FINISH_BYTES,
        ROPQ_CLIENT_REGISTER_STATE_BYTES,
        ROPQ_CLIENT_LOGIN_STATE_BYTES,
        ROPQ_SERVER_LOGIN_STATE_BYTES,
        ROPQ_SESSION_KEY_BYTES,
        ROPQ_EXPORT_KEY_BYTES,
        ROPQ_DEFAULT_MEMORY_KIB,
        ROPQ_DEFAULT_ITERATIONS,
        ROPQ_MAX_MEMORY_KIB,
        ROPQ_MAX_ITERATIONS,
    ];
    assert_eq!(rust, c);

    // A constant added to the header has to be added to both lists.
    let header = include_str!("../include/rust_opaque_ffi.h");
    let defined = header
        .lines()
        .filter(|line| line.starts_with("#define ROPQ_"))
        .count();
    assert_eq!(defined, rust.len());
}
