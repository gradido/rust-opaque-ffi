//! The server's half on the command line, hex in and hex out, one step per call. tests/js lets the
//! WebAssembly client log in against it: the two builds that a release ships, talking to each other.
//!
//!   cargo run --example server -- setup
//!   cargo run --example server -- public-key <setup>
//!   cargo run --example server -- register <setup> <credential id> <request>
//!   cargo run --example server -- login <setup> <credential id> <request> [record]
//!   cargo run --example server -- finish <state> <finish>

use rust_opaque_ffi::abi::Failure;
use rust_opaque_ffi::server;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

fn run(arguments: &[&str]) -> Result<String, Failure> {
    Ok(match arguments {
        ["setup"] => hex(&*server::setup_create()),
        ["public-key", setup] => hex(&*server::public_key(&unhex(setup))?),
        ["register", setup, id, request] => hex(&*server::register_response(
            &unhex(setup),
            id.as_bytes(),
            &unhex(request),
        )?),
        ["login", setup, id, request, record @ ..] => {
            let record = record.first().map(|record| unhex(record));
            let started =
                server::login_start(&unhex(setup), record.as_deref(), id.as_bytes(), &unhex(request))?;
            format!("{} {}", hex(&*started.state), hex(&*started.response))
        }
        ["finish", state, finish] => hex(&*server::login_finish(&unhex(state), &unhex(finish))?),
        _ => panic!("see the comment at the top of examples/server.rs"),
    })
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match run(&arguments) {
        Ok(answer) => println!("{answer}"),
        Err(failure) => {
            eprintln!("{failure:?}");
            std::process::exit(1);
        }
    }
}
