//! The `extern "C"` functions: the caller's pointers and lengths become Rust values here, and nothing
//! else in the crate ever sees a raw pointer.
//!
//! Every function catches panics and answers `ROPQ_ERR_PANIC` instead of unwinding into C. (In
//! WebAssembly a panic is a trap: the JavaScript call throws.)

use std::ffi::{CStr, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::abi::*;
use crate::client;
#[cfg(not(target_arch = "wasm32"))]
use crate::server;
use crate::suite::Bytes;

fn guard(f: impl FnOnce() -> Result<(), Failure>) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => ROPQ_OK,
        Ok(Err(failure)) => failure.status(),
        Err(_) => ROPQ_ERR_PANIC,
    }
}

/// # Safety
/// `p` is null or points to `len` readable bytes that live for the call.
unsafe fn bytes<'a>(p: *const u8, len: usize) -> Result<&'a [u8], Failure> {
    if p.is_null() {
        return Err(Failure::InvalidArgument);
    }
    // SAFETY: checked for null; the rest is the caller's promise.
    Ok(unsafe { std::slice::from_raw_parts(p, len) })
}

/// A password or a credential id: never empty, and no longer than the protocol can encode.
///
/// # Safety
/// As [`bytes`].
unsafe fn name<'a>(p: *const u8, len: usize) -> Result<&'a [u8], Failure> {
    if !(1..=usize::from(u16::MAX)).contains(&len) {
        return Err(Failure::InvalidArgument);
    }
    unsafe { bytes(p, len) }
}

/// Checked before any work is done and written after the inputs were read for the last time, so an
/// output may overlap an input.
struct Out<const N: usize>(*mut u8);

impl<const N: usize> Out<N> {
    fn new(p: *mut u8) -> Result<Self, Failure> {
        if p.is_null() {
            Err(Failure::InvalidArgument)
        } else {
            Ok(Self(p))
        }
    }

    /// # Safety
    /// The pointer given to `new` has `N` writable bytes.
    unsafe fn write(self, value: &Bytes<N>) {
        // SAFETY: checked for null in `new`; `value` is this crate's own memory.
        unsafe { std::ptr::copy_nonoverlapping(value.as_ptr(), self.0, N) };
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ropq_abi_version() -> u32 {
    ROPQ_ABI_VERSION
}

#[unsafe(no_mangle)]
pub extern "C" fn ropq_status_string(status: i32) -> *const c_char {
    let name: &'static CStr = match status {
        ROPQ_OK => c"ok",
        ROPQ_ERR_INVALID_ARGUMENT => c"invalid argument",
        ROPQ_ERR_MESSAGE => c"not a valid message from the other side",
        ROPQ_ERR_NO_MEMORY => c"out of memory",
        ROPQ_ERR_STORED => c"the stored setup, record or state is not valid",
        ROPQ_ERR_REFUSED => c"wrong password",
        ROPQ_ERR_INTERNAL | ROPQ_ERR_PANIC => c"internal error",
        _ => c"unknown status",
    };
    name.as_ptr()
}

/// # Safety
/// As the header says: every input points to its length in readable bytes, every output to as many
/// writable ones as its array is long.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ropq_client_register_start(
    password: *const u8,
    password_len: usize,
    state: *mut u8,
    request: *mut u8,
) -> i32 {
    guard(|| unsafe {
        let (state, request) = (Out::new(state)?, Out::new(request)?);
        let started = client::register_start(name(password, password_len)?)?;
        state.write(&started.state);
        request.write(&started.request);
        Ok(())
    })
}

/// # Safety
/// As [`ropq_client_register_start`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ropq_client_register_finish(
    password: *const u8,
    password_len: usize,
    state: *const u8,
    state_len: usize,
    response: *const u8,
    response_len: usize,
    memory_kib: u32,
    iterations: u32,
    record: *mut u8,
    export_key: *mut u8,
    server_public_key: *mut u8,
) -> i32 {
    guard(|| unsafe {
        let (record, export_key) = (Out::new(record)?, Out::new(export_key)?);
        let server_public_key = Out::new(server_public_key)?;
        let registered = client::register_finish(
            name(password, password_len)?,
            bytes(state, state_len)?,
            bytes(response, response_len)?,
            memory_kib,
            iterations,
        )?;
        record.write(&registered.record);
        export_key.write(&registered.export_key);
        server_public_key.write(&registered.server_public_key);
        Ok(())
    })
}

/// # Safety
/// As [`ropq_client_register_start`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ropq_client_login_start(
    password: *const u8,
    password_len: usize,
    state: *mut u8,
    request: *mut u8,
) -> i32 {
    guard(|| unsafe {
        let (state, request) = (Out::new(state)?, Out::new(request)?);
        let started = client::login_start(name(password, password_len)?)?;
        state.write(&started.state);
        request.write(&started.request);
        Ok(())
    })
}

/// # Safety
/// As [`ropq_client_register_start`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ropq_client_login_finish(
    password: *const u8,
    password_len: usize,
    state: *const u8,
    state_len: usize,
    response: *const u8,
    response_len: usize,
    memory_kib: u32,
    iterations: u32,
    finish: *mut u8,
    session_key: *mut u8,
    export_key: *mut u8,
    server_public_key: *mut u8,
) -> i32 {
    guard(|| unsafe {
        let (finish, session_key) = (Out::new(finish)?, Out::new(session_key)?);
        let (export_key, server_public_key) = (Out::new(export_key)?, Out::new(server_public_key)?);
        let logged_in = client::login_finish(
            name(password, password_len)?,
            bytes(state, state_len)?,
            bytes(response, response_len)?,
            memory_kib,
            iterations,
        )?;
        finish.write(&logged_in.finish);
        session_key.write(&logged_in.session_key);
        export_key.write(&logged_in.export_key);
        server_public_key.write(&logged_in.server_public_key);
        Ok(())
    })
}

/// # Safety
/// As [`ropq_client_register_start`].
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ropq_server_setup_create(setup: *mut u8) -> i32 {
    guard(|| unsafe {
        Out::new(setup)?.write(&server::setup_create());
        Ok(())
    })
}

/// # Safety
/// As [`ropq_client_register_start`].
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ropq_server_public_key(
    setup: *const u8,
    setup_len: usize,
    public_key: *mut u8,
) -> i32 {
    guard(|| unsafe {
        let public_key = Out::new(public_key)?;
        public_key.write(&server::public_key(bytes(setup, setup_len)?)?);
        Ok(())
    })
}

/// # Safety
/// As [`ropq_client_register_start`].
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ropq_server_register_response(
    setup: *const u8,
    setup_len: usize,
    credential_id: *const u8,
    credential_id_len: usize,
    request: *const u8,
    request_len: usize,
    response: *mut u8,
) -> i32 {
    guard(|| unsafe {
        let response = Out::new(response)?;
        response.write(&server::register_response(
            bytes(setup, setup_len)?,
            name(credential_id, credential_id_len)?,
            bytes(request, request_len)?,
        )?);
        Ok(())
    })
}

/// # Safety
/// As [`ropq_client_register_start`].
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ropq_server_record_check(record: *const u8, record_len: usize) -> i32 {
    guard(|| unsafe { server::record_check(bytes(record, record_len)?) })
}

/// # Safety
/// As [`ropq_client_register_start`]; `record` may be null.
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ropq_server_login_start(
    setup: *const u8,
    setup_len: usize,
    record: *const u8,
    record_len: usize,
    credential_id: *const u8,
    credential_id_len: usize,
    request: *const u8,
    request_len: usize,
    state: *mut u8,
    response: *mut u8,
) -> i32 {
    guard(|| unsafe {
        let (state, response) = (Out::new(state)?, Out::new(response)?);
        // A null record with a length is a caller that lost a pointer, not an unknown member.
        let record = if record.is_null() && record_len == 0 {
            None
        } else {
            Some(bytes(record, record_len)?)
        };
        let started = server::login_start(
            bytes(setup, setup_len)?,
            record,
            name(credential_id, credential_id_len)?,
            bytes(request, request_len)?,
        )?;
        state.write(&started.state);
        response.write(&started.response);
        Ok(())
    })
}

/// # Safety
/// As [`ropq_client_register_start`].
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ropq_server_login_finish(
    state: *const u8,
    state_len: usize,
    finish: *const u8,
    finish_len: usize,
    session_key: *mut u8,
) -> i32 {
    guard(|| unsafe {
        let session_key = Out::new(session_key)?;
        session_key.write(&server::login_finish(
            bytes(state, state_len)?,
            bytes(finish, finish_len)?,
        )?);
        Ok(())
    })
}

/// Memory for the JavaScript side to pass bytes through; null when there is none.
#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub extern "C" fn ropq_wasm_alloc(len: usize) -> *mut u8 {
    let mut memory: Vec<u8> = Vec::new();
    if len == 0 || memory.try_reserve_exact(len).is_err() {
        return std::ptr::null_mut();
    }
    memory.resize(len, 0);
    Box::into_raw(memory.into_boxed_slice()).cast()
}

/// Wipes it first: the password and the keys went through here.
///
/// # Safety
/// `p` came from `ropq_wasm_alloc(len)` and was not freed yet.
#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ropq_wasm_free(p: *mut u8, len: usize) {
    use zeroize::Zeroize;
    // SAFETY: the caller's promise; this is the box `ropq_wasm_alloc` gave away.
    let mut memory = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(p, len)) };
    memory.zeroize();
}
