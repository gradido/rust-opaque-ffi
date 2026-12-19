//! The key stretching: argon2id on the client, as RFC 9807 prescribes it -- a salt of 16 zero bytes,
//! because the input is already different for every member -- but with one lane, which is all a
//! browser's single thread can use.

use std::cell::RefCell;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use opaque_ke::errors::InternalError;
use opaque_ke::generic_array::{ArrayLength, GenericArray};
use opaque_ke::ksf::Ksf;
use zeroize::Zeroize;

use crate::abi::{Failure, ROPQ_MAX_ITERATIONS, ROPQ_MAX_MEMORY_KIB};

/// OWASP's equivalent minimums for argon2id: memory in KiB, iterations. The parameters reach the
/// client from the server, and a server that asks for less is not obeyed.
const MINIMUMS: [(u32, u32); 5] = [(47104, 1), (19456, 2), (12288, 3), (9216, 4), (7168, 5)];

/// argon2 with its memory already allocated, so that running out of it is an answer of its own.
/// The default, which opaque-ke's trait asks for, has none and refuses to hash.
#[derive(Default)]
pub struct Stretching(Option<(Params, RefCell<Vec<Block>>)>);

impl Stretching {
    pub fn new(memory_kib: u32, iterations: u32) -> Result<Self, Failure> {
        let enough = MINIMUMS
            .iter()
            .any(|&(memory, passes)| memory_kib >= memory && iterations >= passes);
        if !enough || memory_kib > ROPQ_MAX_MEMORY_KIB || iterations > ROPQ_MAX_ITERATIONS {
            return Err(Failure::InvalidArgument);
        }
        let params = Params::new(memory_kib, iterations, 1, None).map_err(|_| Failure::InvalidArgument)?;
        let mut memory = Vec::new();
        memory
            .try_reserve_exact(params.block_count())
            .map_err(|_| Failure::NoMemory)?;
        memory.resize(params.block_count(), Block::default());
        Ok(Self(Some((params, RefCell::new(memory)))))
    }

    fn fill(&self, input: &[u8], output: &mut [u8]) -> Option<()> {
        let (params, memory) = self.0.as_ref()?;
        let mut memory = memory.borrow_mut();
        let done = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone())
            .hash_password_into_with_memory(input, &[0; 16], output, memory.as_mut_slice())
            .ok();
        // With these a guess could be checked without the work of argon2.
        memory.iter_mut().for_each(Zeroize::zeroize);
        done
    }
}

impl Ksf for Stretching {
    fn hash<L: ArrayLength<u8>>(
        &self,
        input: GenericArray<u8, L>,
    ) -> Result<GenericArray<u8, L>, InternalError> {
        let mut output = GenericArray::default();
        self.fill(&input, &mut output).ok_or(InternalError::KsfError)?;
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What libsodium 1.0.18's crypto_pwhash (argon2id13) answers for 64 bytes of 0x2a and a salt of
    /// zeros: another implementation, so a change in ours cannot go unnoticed.
    #[test]
    fn agrees_with_libsodium() {
        for (memory_kib, iterations, expected) in [
            (
                47104,
                1,
                "95d2795b1df9d222c1ec038d76cbbed161e9c4ce47c0f5cb1d249f6fb5e601f8ec6b36c083afc5c01ec66630926497e916f217622492d05698a54fc2d906441f",
            ),
            (
                19456,
                2,
                "a61f5b25dc3c30a79d8f103626c35a32819096161113853a713686f171424a49a5fd861798db2b6ba9b96fb559dfcd42d0927d9ec2874b202fbd08c35ba41024",
            ),
            (
                7168,
                5,
                "471252354d13f96c873ad7c44b82e8bdef8c11c3b852ae0c0844540c030a7ff3e864f11277c896b8efe1316c13a0b10bc5d2d08c5124f884aade618f7ae1fbc7",
            ),
        ] {
            let mut output = [0; 64];
            Stretching::new(memory_kib, iterations)
                .unwrap()
                .fill(&[0x2a; 64], &mut output)
                .unwrap();
            let hex: String = output.iter().map(|byte| format!("{byte:02x}")).collect();
            assert_eq!(hex, expected, "{memory_kib} KiB, {iterations} iterations");
        }
    }

    #[test]
    fn refuses_parameters_outside_the_bounds() {
        for (memory_kib, iterations) in [
            (0, 0),
            (47103, 1),
            (19455, 2),
            (7167, 64),
            (1024 * 1024 + 1, 1),
            (47104, 65),
        ] {
            assert_eq!(
                Stretching::new(memory_kib, iterations).err(),
                Some(Failure::InvalidArgument)
            );
        }
        assert!(Stretching::new(65536, 3).is_ok());
    }
}
