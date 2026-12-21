use psqnet_transport::AliceCryptoLen;

use crate::crypto::{SupportedCipher, SupportedKem, SupportedSecretKey};

#[derive(Clone, Copy)]
pub enum RecognizedAlgorithmId {
    Aes256Gcm = 1,
    MlKem1024 = 2,
    MlDsa87 = 3,
}

#[derive(Clone, Copy)]
pub struct AllowedAlgorithms(u64);

pub enum AlgorithmError {
    MissingCipher,
    MissingKem,
    MissingPublicKey,
}

impl AllowedAlgorithms {
    pub fn is_allowed(&self, algorithm_id: RecognizedAlgorithmId) -> bool {
        self.0 & (1 << algorithm_id as u32) > 0
    }

    pub fn is_unique_protocol(&self) -> bool {
        self.0 == 0b1111
    }

    pub fn add(self, algorithm_id: RecognizedAlgorithmId) -> Self {
        Self(self.0 | 1 << algorithm_id as u32)
    }

    pub fn remove(self, algorithm_id: RecognizedAlgorithmId) -> Self {
        Self(self.0 & !(1 << algorithm_id as u32))
    }

    pub fn prep_handshake(
        &self,
        secret_key: &SupportedSecretKey,
    ) -> Result<(SupportedCipher, SupportedKem, AliceCryptoLen, AllowedAlgorithms), AlgorithmError> {
        let public_key_id = secret_key.into();
        if !self.is_allowed(public_key_id) {
            return Err(AlgorithmError::MissingPublicKey);
        }

        let cipher = SupportedCipher::Aes256Gcm();
        let cipher_id = (&cipher).into();
        if !self.is_allowed(cipher_id) {
            return Err(AlgorithmError::MissingCipher);
        }

        let kem = SupportedKem::MlKem1024;
        let kem_id = (&kem).into();
        if !self.is_allowed(kem_id) {
            return Err(AlgorithmError::MissingKem);
        }

        let crypto_len = AliceCryptoLen {
            tag_len: cipher.tag_len(),
            encapsulation_key_len: kem.encapsulation_key_len(),
            kem_ciphertext_len: kem.ciphertext_len(),
            alices_public_key_len: secret_key.public_key_len(),
            alices_sign_len: secret_key.sign_len(),
        };
        let code: Self = public_key_id.into();
        Ok((cipher, kem, crypto_len, code.add(cipher_id).add(kem_id)))
    }
}

impl Default for AllowedAlgorithms {
    fn default() -> Self {
        Self(1)
    }
}

impl From<RecognizedAlgorithmId> for AllowedAlgorithms {
    fn from(value: RecognizedAlgorithmId) -> Self {
        AllowedAlgorithms(value as u64)
    }
}

impl TryFrom<u64> for AllowedAlgorithms {
    type Error = ();

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        if value & 1 > 0 { Ok(Self(value)) } else { Err(()) }
    }
}

impl From<AllowedAlgorithms> for u64 {
    fn from(value: AllowedAlgorithms) -> Self {
        value.0
    }
}
