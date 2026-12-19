//! The cipher suite, and what the client and the server half share.

use opaque_ke::errors::ProtocolError;
use opaque_ke::{CipherSuite, Ristretto255, TripleDh};
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::abi::Failure;
use crate::stretching::Stretching;

/// ristretto255-SHA512 with 3DH, the first configuration RFC 9807 recommends. Changing anything
/// here makes every stored record worthless.
pub struct Suite;

impl CipherSuite for Suite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, Sha512>;
    type Ksf = Stretching;
}

/// Bytes that are wiped when they are dropped: states and keys, and for simplicity the public
/// messages too.
pub type Bytes<const N: usize> = Zeroizing<[u8; N]>;

/// The sizes are constants of the header, so one that differs is a bug in this crate and panics.
pub fn fixed<const N: usize>(bytes: impl AsRef<[u8]>) -> Bytes<N> {
    let mut out = Zeroizing::new([0; N]);
    out.copy_from_slice(bytes.as_ref());
    out
}

/// The length first: whatever comes in has exactly one valid length.
pub fn parse<T, const N: usize>(
    bytes: &[u8],
    deserialize: impl FnOnce(&[u8]) -> Result<T, ProtocolError>,
    failure: Failure,
) -> Result<T, Failure> {
    if bytes.len() != N {
        return Err(failure);
    }
    deserialize(bytes).map_err(|_| failure)
}

pub fn failure(error: ProtocolError) -> Failure {
    match error {
        ProtocolError::InvalidLoginError => Failure::Refused,
        ProtocolError::LibraryError(_) => Failure::Internal,
        // A group element or a value that parsed and still must not be accepted.
        _ => Failure::Message,
    }
}
