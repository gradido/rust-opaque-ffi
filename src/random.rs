//! Randomness from the operating system, or from the browser's crypto.getRandomValues.

use opaque_ke::rand::{CryptoRng, Error, RngCore};

pub struct SystemRandom;

#[cfg(not(target_arch = "wasm32"))]
fn fill(dest: &mut [u8]) {
    // Without randomness nothing here is safe to do. The panic becomes ROPQ_ERR_PANIC.
    getrandom::getrandom(dest).expect("the operating system has no randomness");
}

#[cfg(target_arch = "wasm32")]
fn fill(dest: &mut [u8]) {
    #[link(wasm_import_module = "env")]
    unsafe extern "C" {
        fn ropq_random(out: *mut u8, len: usize);
    }
    // SAFETY: the import, js/opaque_client.js, writes exactly `len` bytes; an exception it throws
    // ends the call.
    unsafe { ropq_random(dest.as_mut_ptr(), dest.len()) }
}

impl CryptoRng for SystemRandom {}

impl RngCore for SystemRandom {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0; 4];
        fill(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        fill(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        fill(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        fill(dest);
        Ok(())
    }
}
