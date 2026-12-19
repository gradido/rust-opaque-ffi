//! The server's half: a few curve operations per call, no argon2 and no password.

use opaque_ke::{
    CredentialFinalization, CredentialRequest, RegistrationRequest, RegistrationUpload, ServerLogin,
    ServerLoginParameters, ServerRegistration, ServerSetup,
};

use crate::abi::*;
use crate::random::SystemRandom;
use crate::suite::{Bytes, Suite, failure, fixed, parse};

pub struct LoginStarted {
    pub state: Bytes<ROPQ_SERVER_LOGIN_STATE_BYTES>,
    pub response: Bytes<ROPQ_LOGIN_RESPONSE_BYTES>,
}

fn read_setup(setup: &[u8]) -> Result<ServerSetup<Suite>, Failure> {
    parse::<_, ROPQ_SERVER_SETUP_BYTES>(setup, ServerSetup::<Suite>::deserialize, Failure::Stored)
}

pub fn setup_create() -> Bytes<ROPQ_SERVER_SETUP_BYTES> {
    fixed(ServerSetup::<Suite>::new(&mut SystemRandom).serialize())
}

pub fn public_key(setup: &[u8]) -> Result<Bytes<ROPQ_SERVER_PUBLIC_KEY_BYTES>, Failure> {
    Ok(fixed(read_setup(setup)?.keypair().public().serialize()))
}

pub fn register_response(
    setup: &[u8],
    credential_id: &[u8],
    request: &[u8],
) -> Result<Bytes<ROPQ_REGISTER_RESPONSE_BYTES>, Failure> {
    let request = parse::<_, ROPQ_REGISTER_REQUEST_BYTES>(
        request,
        RegistrationRequest::<Suite>::deserialize,
        Failure::Message,
    )?;
    let started =
        ServerRegistration::<Suite>::start(&read_setup(setup)?, request, credential_id).map_err(failure)?;
    Ok(fixed(started.message.serialize()))
}

pub fn record_check(record: &[u8]) -> Result<(), Failure> {
    parse::<_, ROPQ_RECORD_BYTES>(record, RegistrationUpload::<Suite>::deserialize, Failure::Message)?;
    Ok(())
}

/// Without a record the answer is made up, and looks like one for a member with another password.
pub fn login_start(
    setup: &[u8],
    record: Option<&[u8]>,
    credential_id: &[u8],
    request: &[u8],
) -> Result<LoginStarted, Failure> {
    let request = parse::<_, ROPQ_LOGIN_REQUEST_BYTES>(
        request,
        CredentialRequest::<Suite>::deserialize,
        Failure::Message,
    )?;
    let record = record
        .map(|record| {
            parse::<_, ROPQ_RECORD_BYTES>(record, ServerRegistration::<Suite>::deserialize, Failure::Stored)
        })
        .transpose()?;
    let started = ServerLogin::<Suite>::start(
        &mut SystemRandom,
        &read_setup(setup)?,
        record,
        request,
        credential_id,
        ServerLoginParameters::default(),
    )
    .map_err(failure)?;
    Ok(LoginStarted {
        state: fixed(started.state.serialize()),
        response: fixed(started.message.serialize()),
    })
}

pub fn login_finish(state: &[u8], finish: &[u8]) -> Result<Bytes<ROPQ_SESSION_KEY_BYTES>, Failure> {
    let state =
        parse::<_, ROPQ_SERVER_LOGIN_STATE_BYTES>(state, ServerLogin::<Suite>::deserialize, Failure::Stored)?;
    let finish = parse::<_, ROPQ_LOGIN_FINISH_BYTES>(
        finish,
        CredentialFinalization::<Suite>::deserialize,
        Failure::Message,
    )?;
    let finished = state
        .finish(finish, ServerLoginParameters::default())
        .map_err(failure)?;
    Ok(fixed(finished.session_key))
}
