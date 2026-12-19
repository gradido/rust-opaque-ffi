//! The constants of `include/rust_opaque_ffi.h`. `tests/header.rs` compiles the header and holds
//! both to each other.

/// Moves with every change to the header that a compiled caller would notice.
pub const ROPQ_ABI_VERSION: u32 = 1;

pub const ROPQ_OK: i32 = 0;
pub const ROPQ_ERR_INVALID_ARGUMENT: i32 = -1;
pub const ROPQ_ERR_MESSAGE: i32 = -2;
pub const ROPQ_ERR_NO_MEMORY: i32 = -3;
pub const ROPQ_ERR_STORED: i32 = -4;
pub const ROPQ_ERR_REFUSED: i32 = -5;
pub const ROPQ_ERR_INTERNAL: i32 = -6;
pub const ROPQ_ERR_PANIC: i32 = -99;

pub const ROPQ_SERVER_SETUP_BYTES: usize = 128;
pub const ROPQ_SERVER_PUBLIC_KEY_BYTES: usize = 32;
pub const ROPQ_RECORD_BYTES: usize = 192;

pub const ROPQ_REGISTER_REQUEST_BYTES: usize = 32;
pub const ROPQ_REGISTER_RESPONSE_BYTES: usize = 64;
pub const ROPQ_LOGIN_REQUEST_BYTES: usize = 96;
pub const ROPQ_LOGIN_RESPONSE_BYTES: usize = 320;
pub const ROPQ_LOGIN_FINISH_BYTES: usize = 64;

pub const ROPQ_CLIENT_REGISTER_STATE_BYTES: usize = 64;
pub const ROPQ_CLIENT_LOGIN_STATE_BYTES: usize = 192;
pub const ROPQ_SERVER_LOGIN_STATE_BYTES: usize = 128;

pub const ROPQ_SESSION_KEY_BYTES: usize = 64;
pub const ROPQ_EXPORT_KEY_BYTES: usize = 64;

pub const ROPQ_DEFAULT_MEMORY_KIB: u32 = 47104;
pub const ROPQ_DEFAULT_ITERATIONS: u32 = 1;
pub const ROPQ_MAX_MEMORY_KIB: u32 = 1024 * 1024;
pub const ROPQ_MAX_ITERATIONS: u32 = 64;

/// What goes wrong, before it becomes a status code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    InvalidArgument,
    Message,
    NoMemory,
    Stored,
    Refused,
    Internal,
}

impl Failure {
    pub fn status(self) -> i32 {
        match self {
            Failure::InvalidArgument => ROPQ_ERR_INVALID_ARGUMENT,
            Failure::Message => ROPQ_ERR_MESSAGE,
            Failure::NoMemory => ROPQ_ERR_NO_MEMORY,
            Failure::Stored => ROPQ_ERR_STORED,
            Failure::Refused => ROPQ_ERR_REFUSED,
            Failure::Internal => ROPQ_ERR_INTERNAL,
        }
    }
}
