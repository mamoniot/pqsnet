use psqnet_transport::{CHAINING_KEY_LEN, CIPHER_KEY_LEN, SymmetricCtx};

use crate::crypto::RecognizedAlgorithmId;

pub enum SupportedCipher {
    Aes256Gcm(),
}

impl SymmetricCtx for SupportedCipher {
    fn encrypt_in_place(&mut self, key: &[u8; CIPHER_KEY_LEN], domain: u8, plaintext_and_tag: &mut [u8]) {
        match self {
            SupportedCipher::Aes256Gcm() => todo!(),
        }
    }

    fn decrypt_in_place(&mut self, key: &[u8; CIPHER_KEY_LEN], domain: u8, ciphertext_and_tag: &mut [u8]) -> bool {
        match self {
            SupportedCipher::Aes256Gcm() => todo!(),
        }
    }

    fn kdf(&mut self, domain: u8, chaining_key: &[u8; CHAINING_KEY_LEN], key_material: &[u8], dest: &mut [u8]) {
        todo!()
    }
}

impl SupportedCipher {
    pub fn tag_len(&self) -> usize {
        match self {
            SupportedCipher::Aes256Gcm() => 16,
        }
    }
}

impl From<&SupportedCipher> for RecognizedAlgorithmId {
    fn from(value: &SupportedCipher) -> Self {
        match value {
            SupportedCipher::Aes256Gcm() => RecognizedAlgorithmId::Aes256Gcm,
        }
    }
}
