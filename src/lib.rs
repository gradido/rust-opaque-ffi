//! OPAQUE (RFC 9807) behind a C interface, and its client half as WebAssembly.
//!
//! `include/rust_opaque_ffi.h` is the interface; this crate implements it. The protocol is
//! opaque-ke's; what is here is the choice of the cipher suite, the key stretching, and bytes in
//! and out.
//!
//! Safe Rust ends at the `extern "C"` line. `unsafe` lives in [`ffi`] and, for the one function the
//! browser provides, in `random`; everything else is denied it.
#![deny(unsafe_code)]

pub mod abi;
pub mod client;
#[allow(unsafe_code)]
pub mod ffi;
#[allow(unsafe_code)]
mod random;
// The browser has no use for it, and every function less is less to download.
#[cfg(not(target_arch = "wasm32"))]
pub mod server;
pub mod stretching;
mod suite;
