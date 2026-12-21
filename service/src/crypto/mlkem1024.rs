use crate::crypto::{Ciphertext, EncapsulationKey, SharedSecret, SupportedKemKey};

pub const ENCAPSULATION_KEY_LEN: usize = 1568;
pub const CIPHERTEXT_LEN: usize = 1568;
pub const SHARED_SECRET_LEN: usize = 32;

pub struct DecapsulationKey {}

pub fn generate() -> (EncapsulationKey, SupportedKemKey) {
    todo!()
}

#[must_use]
pub fn encapsulate(encapsulation_key: &[u8]) -> Option<(Ciphertext, SharedSecret)> {
    todo!()
}

impl DecapsulationKey {
    #[must_use]
    pub fn decapsulate(&mut self, ciphertext: &[u8]) -> Option<SharedSecret> {
        todo!()
    }
}
