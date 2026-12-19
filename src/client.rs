//! The member's half: the only one that knows the password, and the one that pays for argon2.

use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration, ClientRegistrationFinishParameters,
    CredentialResponse, Identifiers, RegistrationResponse,
};

use crate::abi::*;
use crate::random::SystemRandom;
use crate::stretching::Stretching;
use crate::suite::{Bytes, Suite, failure, fixed, parse};

pub struct Started<const STATE: usize, const REQUEST: usize> {
    pub state: Bytes<STATE>,
    pub request: Bytes<REQUEST>,
}

pub struct Registered {
    pub record: Bytes<ROPQ_RECORD_BYTES>,
    pub export_key: Bytes<ROPQ_EXPORT_KEY_BYTES>,
    pub server_public_key: Bytes<ROPQ_SERVER_PUBLIC_KEY_BYTES>,
}

pub struct LoggedIn {
    pub finish: Bytes<ROPQ_LOGIN_FINISH_BYTES>,
    pub session_key: Bytes<ROPQ_SESSION_KEY_BYTES>,
    pub export_key: Bytes<ROPQ_EXPORT_KEY_BYTES>,
    pub server_public_key: Bytes<ROPQ_SERVER_PUBLIC_KEY_BYTES>,
}

pub fn register_start(
    password: &[u8],
) -> Result<Started<ROPQ_CLIENT_REGISTER_STATE_BYTES, ROPQ_REGISTER_REQUEST_BYTES>, Failure> {
    let started = ClientRegistration::<Suite>::start(&mut SystemRandom, password).map_err(failure)?;
    Ok(Started {
        state: fixed(started.state.serialize()),
        request: fixed(started.message.serialize()),
    })
}

pub fn register_finish(
    password: &[u8],
    state: &[u8],
    response: &[u8],
    memory_kib: u32,
    iterations: u32,
) -> Result<Registered, Failure> {
    let state = parse::<_, ROPQ_CLIENT_REGISTER_STATE_BYTES>(
        state,
        ClientRegistration::<Suite>::deserialize,
        Failure::Stored,
    )?;
    let response = parse::<_, ROPQ_REGISTER_RESPONSE_BYTES>(
        response,
        RegistrationResponse::<Suite>::deserialize,
        Failure::Message,
    )?;
    let stretching = Stretching::new(memory_kib, iterations)?;
    let parameters = ClientRegistrationFinishParameters::new(Identifiers::default(), Some(&stretching));
    let finished = state
        .finish(&mut SystemRandom, password, response, parameters)
        .map_err(failure)?;
    Ok(Registered {
        record: fixed(finished.message.serialize()),
        export_key: fixed(finished.export_key),
        server_public_key: fixed(finished.server_s_pk.serialize()),
    })
}

pub fn login_start(
    password: &[u8],
) -> Result<Started<ROPQ_CLIENT_LOGIN_STATE_BYTES, ROPQ_LOGIN_REQUEST_BYTES>, Failure> {
    let started = ClientLogin::<Suite>::start(&mut SystemRandom, password).map_err(failure)?;
    Ok(Started {
        state: fixed(started.state.serialize()),
        request: fixed(started.message.serialize()),
    })
}

pub fn login_finish(
    password: &[u8],
    state: &[u8],
    response: &[u8],
    memory_kib: u32,
    iterations: u32,
) -> Result<LoggedIn, Failure> {
    let state =
        parse::<_, ROPQ_CLIENT_LOGIN_STATE_BYTES>(state, ClientLogin::<Suite>::deserialize, Failure::Stored)?;
    let response = parse::<_, ROPQ_LOGIN_RESPONSE_BYTES>(
        response,
        CredentialResponse::<Suite>::deserialize,
        Failure::Message,
    )?;
    let stretching = Stretching::new(memory_kib, iterations)?;
    let parameters = ClientLoginFinishParameters::new(None, Identifiers::default(), Some(&stretching));
    let finished = state
        .finish(&mut SystemRandom, password, response, parameters)
        .map_err(failure)?;
    Ok(LoggedIn {
        finish: fixed(finished.message.serialize()),
        session_key: fixed(finished.session_key),
        export_key: fixed(finished.export_key),
        server_public_key: fixed(finished.server_s_pk.serialize()),
    })
}
