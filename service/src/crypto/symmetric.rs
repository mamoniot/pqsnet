use psqnet_transport::{CIPHER_KEY_LEN, DOMAIN_LEN, KDF_OUTPUT_LEN, KdfSuite, SymmetricSuite};

use crate::crypto::{AES_256_GCM, AlgNo};

pub enum SupportedCipher {
    Aes256Gcm(),
}

impl SymmetricSuite for SupportedCipher {
    fn encrypt_in_place(&mut self, key: &[u8; CIPHER_KEY_LEN], domain: u8, aad: &[u8], plaintext_and_tag: &mut [u8]) {
        match self {
            SupportedCipher::Aes256Gcm() => todo!(),
        }
    }

    fn decrypt_in_place(
        &mut self,
        key: &[u8; CIPHER_KEY_LEN],
        domain: u8,
        aad: &[u8],
        ciphertext_and_tag: &mut [u8],
    ) -> bool {
        match self {
            SupportedCipher::Aes256Gcm() => todo!(),
        }
    }
}

impl KdfSuite for SupportedCipher {
    fn kdf(&mut self, domain: &[u8; DOMAIN_LEN], key_material: &[u8]) -> [u8; KDF_OUTPUT_LEN] {
        todo!("shake256")
    }
}

impl SupportedCipher {
    pub fn tag_len(&self) -> usize {
        match self {
            SupportedCipher::Aes256Gcm() => 16,
        }
    }
}

impl From<&SupportedCipher> for AlgNo {
    fn from(value: &SupportedCipher) -> Self {
        match value {
            SupportedCipher::Aes256Gcm() => AES_256_GCM,
        }
    }
}

impl TryFrom<AlgNo> for SupportedCipher {
    type Error = ();

    fn try_from(value: AlgNo) -> Result<Self, Self::Error> {
        Ok(match value {
            AES_256_GCM => SupportedCipher::Aes256Gcm(),
            _ => return Err(()),
        })
    }
}
