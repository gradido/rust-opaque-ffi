//! Both halves through the C interface, as a caller uses them.

use std::ptr::{null, null_mut};

use rust_opaque_ffi::abi::*;
use rust_opaque_ffi::ffi::*;

/// The cheapest parameters that are allowed.
const MEMORY_KIB: u32 = 19456;
const ITERATIONS: u32 = 2;
const PASSWORD: &[u8] = "Grüße-42".as_bytes();
const MEMBER: &[u8] = b"20e14cd8-ab09-4f4b-87a8-06d2e2e9ff68";

type Setup = [u8; ROPQ_SERVER_SETUP_BYTES];
type Record = [u8; ROPQ_RECORD_BYTES];
type Key = [u8; ROPQ_SESSION_KEY_BYTES];

fn new_setup() -> Setup {
    let mut setup = [0; ROPQ_SERVER_SETUP_BYTES];
    assert_eq!(unsafe { ropq_server_setup_create(setup.as_mut_ptr()) }, ROPQ_OK);
    setup
}

struct Registered {
    record: Record,
    export_key: [u8; ROPQ_EXPORT_KEY_BYTES],
    server_public_key: [u8; ROPQ_SERVER_PUBLIC_KEY_BYTES],
}

fn register(setup: &Setup, member: &[u8], password: &[u8]) -> Registered {
    let mut state = [0; ROPQ_CLIENT_REGISTER_STATE_BYTES];
    let mut request = [0; ROPQ_REGISTER_REQUEST_BYTES];
    let mut response = [0; ROPQ_REGISTER_RESPONSE_BYTES];
    let mut done = Registered {
        record: [0; ROPQ_RECORD_BYTES],
        export_key: [0; ROPQ_EXPORT_KEY_BYTES],
        server_public_key: [0; ROPQ_SERVER_PUBLIC_KEY_BYTES],
    };
    unsafe {
        assert_eq!(
            ropq_client_register_start(
                password.as_ptr(),
                password.len(),
                state.as_mut_ptr(),
                request.as_mut_ptr()
            ),
            ROPQ_OK
        );
        assert_eq!(
            ropq_server_register_response(
                setup.as_ptr(),
                setup.len(),
                member.as_ptr(),
                member.len(),
                request.as_ptr(),
                request.len(),
                response.as_mut_ptr()
            ),
            ROPQ_OK
        );
        assert_eq!(
            ropq_client_register_finish(
                password.as_ptr(),
                password.len(),
                state.as_ptr(),
                state.len(),
                response.as_ptr(),
                response.len(),
                MEMORY_KIB,
                ITERATIONS,
                done.record.as_mut_ptr(),
                done.export_key.as_mut_ptr(),
                done.server_public_key.as_mut_ptr(),
            ),
            ROPQ_OK
        );
        assert_eq!(
            ropq_server_record_check(done.record.as_ptr(), done.record.len()),
            ROPQ_OK
        );
    }
    done
}

/// A login up to the server's response.
struct Attempt {
    client_state: [u8; ROPQ_CLIENT_LOGIN_STATE_BYTES],
    server_state: [u8; ROPQ_SERVER_LOGIN_STATE_BYTES],
    response: [u8; ROPQ_LOGIN_RESPONSE_BYTES],
}

fn attempt(setup: &Setup, record: Option<&Record>, member: &[u8], password: &[u8]) -> Attempt {
    let mut attempt = Attempt {
        client_state: [0; ROPQ_CLIENT_LOGIN_STATE_BYTES],
        server_state: [0; ROPQ_SERVER_LOGIN_STATE_BYTES],
        response: [0; ROPQ_LOGIN_RESPONSE_BYTES],
    };
    let mut request = [0; ROPQ_LOGIN_REQUEST_BYTES];
    unsafe {
        assert_eq!(
            ropq_client_login_start(
                password.as_ptr(),
                password.len(),
                attempt.client_state.as_mut_ptr(),
                request.as_mut_ptr()
            ),
            ROPQ_OK
        );
        assert_eq!(
            ropq_server_login_start(
                setup.as_ptr(),
                setup.len(),
                record.map_or(null(), |record| record.as_ptr()),
                record.map_or(0, |record| record.len()),
                member.as_ptr(),
                member.len(),
                request.as_ptr(),
                request.len(),
                attempt.server_state.as_mut_ptr(),
                attempt.response.as_mut_ptr(),
            ),
            ROPQ_OK
        );
    }
    attempt
}

struct LoggedIn {
    finish: [u8; ROPQ_LOGIN_FINISH_BYTES],
    session_key: Key,
    export_key: [u8; ROPQ_EXPORT_KEY_BYTES],
    server_public_key: [u8; ROPQ_SERVER_PUBLIC_KEY_BYTES],
}

impl Attempt {
    fn client_finish(&self, password: &[u8], memory_kib: u32, iterations: u32) -> Result<LoggedIn, i32> {
        let mut done = LoggedIn {
            finish: [0; ROPQ_LOGIN_FINISH_BYTES],
            session_key: [0; ROPQ_SESSION_KEY_BYTES],
            export_key: [0; ROPQ_EXPORT_KEY_BYTES],
            server_public_key: [0; ROPQ_SERVER_PUBLIC_KEY_BYTES],
        };
        let status = unsafe {
            ropq_client_login_finish(
                password.as_ptr(),
                password.len(),
                self.client_state.as_ptr(),
                self.client_state.len(),
                self.response.as_ptr(),
                self.response.len(),
                memory_kib,
                iterations,
                done.finish.as_mut_ptr(),
                done.session_key.as_mut_ptr(),
                done.export_key.as_mut_ptr(),
                done.server_public_key.as_mut_ptr(),
            )
        };
        if status == ROPQ_OK {
            return Ok(done);
        }
        assert_eq!(
            done.finish, [0; ROPQ_LOGIN_FINISH_BYTES],
            "an error leaves the outputs alone"
        );
        assert_eq!(done.session_key, [0; ROPQ_SESSION_KEY_BYTES]);
        Err(status)
    }

    fn server_finish(&self, finish: &[u8]) -> Result<Key, i32> {
        let mut key = [0; ROPQ_SESSION_KEY_BYTES];
        let status = unsafe {
            ropq_server_login_finish(
                self.server_state.as_ptr(),
                self.server_state.len(),
                finish.as_ptr(),
                finish.len(),
                key.as_mut_ptr(),
            )
        };
        if status == ROPQ_OK { Ok(key) } else { Err(status) }
    }
}

#[test]
fn the_right_password_logs_in() {
    let setup = new_setup();
    let registered = register(&setup, MEMBER, PASSWORD);
    let mut session_keys = Vec::new();
    for _ in 0..2 {
        let attempt = attempt(&setup, Some(&registered.record), MEMBER, PASSWORD);
        let client = attempt.client_finish(PASSWORD, MEMORY_KIB, ITERATIONS).unwrap();
        assert_eq!(attempt.server_finish(&client.finish), Ok(client.session_key));
        assert_eq!(
            client.export_key, registered.export_key,
            "the export key stays the same"
        );
        assert_eq!(client.server_public_key, registered.server_public_key);
        session_keys.push(client.session_key);
    }
    assert_ne!(
        session_keys[0], session_keys[1],
        "every session has a key of its own"
    );

    let mut public_key = [0; ROPQ_SERVER_PUBLIC_KEY_BYTES];
    assert_eq!(
        unsafe { ropq_server_public_key(setup.as_ptr(), setup.len(), public_key.as_mut_ptr()) },
        ROPQ_OK
    );
    assert_eq!(public_key, registered.server_public_key);
}

#[test]
fn whatever_does_not_match_is_refused() {
    let setup = new_setup();
    let record = register(&setup, MEMBER, PASSWORD).record;
    let refused = |attempt: Attempt, password: &[u8]| {
        assert_eq!(
            attempt.client_finish(password, MEMORY_KIB, ITERATIONS).err(),
            Some(ROPQ_ERR_REFUSED)
        );
    };
    refused(attempt(&setup, Some(&record), MEMBER, b"wrong"), b"wrong");
    refused(
        attempt(&setup, Some(&record), b"another member", PASSWORD),
        PASSWORD,
    );
    refused(attempt(&setup, None, MEMBER, PASSWORD), PASSWORD);
    refused(attempt(&new_setup(), Some(&record), MEMBER, PASSWORD), PASSWORD);
    // The password between the two steps is another one.
    refused(attempt(&setup, Some(&record), MEMBER, PASSWORD), b"wrong");
    // Other argon2 parameters than at registration.
    let other = attempt(&setup, Some(&record), MEMBER, PASSWORD).client_finish(PASSWORD, 19456, 3);
    assert_eq!(other.err(), Some(ROPQ_ERR_REFUSED));
}

#[test]
fn the_server_refuses_a_finish_that_proves_nothing() {
    let setup = new_setup();
    let record = register(&setup, MEMBER, PASSWORD).record;
    let first = attempt(&setup, Some(&record), MEMBER, PASSWORD);
    let finish = first
        .client_finish(PASSWORD, MEMORY_KIB, ITERATIONS)
        .unwrap()
        .finish;

    let second = attempt(&setup, Some(&record), MEMBER, PASSWORD);
    assert_eq!(
        second.server_finish(&finish),
        Err(ROPQ_ERR_REFUSED),
        "replayed from another login"
    );
    assert_eq!(
        first.server_finish(&[0; ROPQ_LOGIN_FINISH_BYTES]),
        Err(ROPQ_ERR_REFUSED)
    );
    let mut changed = finish;
    changed[0] ^= 1;
    assert_eq!(first.server_finish(&changed), Err(ROPQ_ERR_REFUSED));
    assert_eq!(first.server_finish(&finish[1..]), Err(ROPQ_ERR_MESSAGE));
}

#[test]
fn a_changed_response_is_never_accepted() {
    let setup = new_setup();
    let record = register(&setup, MEMBER, PASSWORD).record;
    let honest = attempt(&setup, Some(&record), MEMBER, PASSWORD);
    // Once in every 16 bytes: in the group elements, the nonce, the masked envelope and the MAC.
    for position in (0..ROPQ_LOGIN_RESPONSE_BYTES).step_by(16) {
        let mut tampered = Attempt { ..honest };
        tampered.response[position] ^= 1;
        let status = tampered.client_finish(PASSWORD, MEMORY_KIB, ITERATIONS).err();
        assert!(
            matches!(status, Some(ROPQ_ERR_REFUSED | ROPQ_ERR_MESSAGE)),
            "byte {position}: {status:?}"
        );
    }
}

#[test]
fn malformed_input_says_whose_it_is() {
    let setup = new_setup();
    let mut response = [0; ROPQ_REGISTER_RESPONSE_BYTES];
    let mut respond = |setup: &[u8], member: &[u8], request: &[u8]| unsafe {
        ropq_server_register_response(
            setup.as_ptr(),
            setup.len(),
            member.as_ptr(),
            member.len(),
            request.as_ptr(),
            request.len(),
            response.as_mut_ptr(),
        )
    };
    let mut state = [0; ROPQ_CLIENT_REGISTER_STATE_BYTES];
    let mut request = [0; ROPQ_REGISTER_REQUEST_BYTES];
    let started = unsafe {
        ropq_client_register_start(
            PASSWORD.as_ptr(),
            PASSWORD.len(),
            state.as_mut_ptr(),
            request.as_mut_ptr(),
        )
    };
    assert_eq!(started, ROPQ_OK);

    assert_eq!(respond(&setup, MEMBER, &request), ROPQ_OK);
    // The client's: no group element, the identity, too short, too long, nothing.
    assert_eq!(respond(&setup, MEMBER, &[0xff; 32]), ROPQ_ERR_MESSAGE);
    assert_eq!(respond(&setup, MEMBER, &[0; 32]), ROPQ_ERR_MESSAGE);
    assert_eq!(respond(&setup, MEMBER, &request[1..]), ROPQ_ERR_MESSAGE);
    assert_eq!(
        respond(&setup, MEMBER, &[&request[..], &[0]].concat()),
        ROPQ_ERR_MESSAGE
    );
    assert_eq!(respond(&setup, MEMBER, &[]), ROPQ_ERR_MESSAGE);
    // The server's own.
    assert_eq!(respond(&setup[1..], MEMBER, &request), ROPQ_ERR_STORED);
    assert_eq!(respond(&setup, &[], &request), ROPQ_ERR_INVALID_ARGUMENT);
    assert_eq!(
        respond(&setup, &vec![1; 65536], &request),
        ROPQ_ERR_INVALID_ARGUMENT
    );
    assert_eq!(respond(&setup, &vec![1; 65535], &request), ROPQ_OK);

    for record in [
        &[0xff; ROPQ_RECORD_BYTES][..],
        &[0; ROPQ_RECORD_BYTES],
        &[1; 3],
        &[],
    ] {
        assert_eq!(
            unsafe { ropq_server_record_check(record.as_ptr(), record.len()) },
            ROPQ_ERR_MESSAGE
        );
    }
}

#[test]
fn a_client_cannot_be_talked_into_weak_parameters() {
    let setup = new_setup();
    let record = register(&setup, MEMBER, PASSWORD).record;
    let attempt = attempt(&setup, Some(&record), MEMBER, PASSWORD);
    for (memory_kib, iterations) in [(0, 0), (8, 1), (19456, 1), (u32::MAX, 1), (47104, u32::MAX)] {
        assert_eq!(
            attempt.client_finish(PASSWORD, memory_kib, iterations).err(),
            Some(ROPQ_ERR_INVALID_ARGUMENT)
        );
    }
}

#[test]
fn null_pointers_and_empty_passwords_are_refused() {
    let setup = new_setup();
    let mut state = [0; ROPQ_SERVER_LOGIN_STATE_BYTES];
    let mut out = [0; ROPQ_LOGIN_RESPONSE_BYTES];
    unsafe {
        assert_eq!(ropq_server_setup_create(null_mut()), ROPQ_ERR_INVALID_ARGUMENT);
        assert_eq!(
            ropq_client_login_start(null(), 4, state.as_mut_ptr(), out.as_mut_ptr()),
            ROPQ_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            ropq_client_login_start(PASSWORD.as_ptr(), 0, state.as_mut_ptr(), out.as_mut_ptr()),
            ROPQ_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            ropq_client_login_start(PASSWORD.as_ptr(), PASSWORD.len(), state.as_mut_ptr(), null_mut()),
            ROPQ_ERR_INVALID_ARGUMENT
        );
        // A record that is null and has a length is not an unknown member.
        assert_eq!(
            ropq_server_login_start(
                setup.as_ptr(),
                setup.len(),
                null(),
                ROPQ_RECORD_BYTES,
                MEMBER.as_ptr(),
                MEMBER.len(),
                out.as_ptr(),
                ROPQ_LOGIN_REQUEST_BYTES,
                state.as_mut_ptr(),
                out.as_mut_ptr(),
            ),
            ROPQ_ERR_INVALID_ARGUMENT
        );
    }
}
