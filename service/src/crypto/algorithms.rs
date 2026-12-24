use std::fmt;

use psqnet_transport::AliceCryptoLen;
use serde::{
    de::{Error, Visitor},
    ser::SerializeSeq,
};

use crate::{
    crypto::{SupportedCipher, SupportedKem, SupportedSecretKey},
    protocol::AlgorithmUid,
};

#[derive(Clone, Copy)]
pub enum RecognizedAlgorithmId {
    // SHA-3 is considered the 0th algorithm because the protocol cannot function without it.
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

impl RecognizedAlgorithmId {
    pub const MAX_ID_NO: u64 = Self::MlDsa87 as u64;
}

impl AllowedAlgorithms {
    pub fn is_allowed(&self, algorithm_id: RecognizedAlgorithmId) -> bool {
        self.0 & (1 << algorithm_id as u32) > 0
    }

    pub fn is_unique_protocol(&self) -> bool {
        self.0 == 0b1111
    }

    pub fn insert(self, algorithm_id: RecognizedAlgorithmId) -> Self {
        Self(self.0 | 1 << algorithm_id as u32)
    }

    pub fn remove(self, algorithm_id: RecognizedAlgorithmId) -> Self {
        Self(self.0 & !(1 << algorithm_id as u32))
    }

    pub fn prep_handshake(
        &self,
        secret_key: &SupportedSecretKey,
    ) -> Result<(SupportedCipher, SupportedKem, AliceCryptoLen, AlgorithmUid), AlgorithmError> {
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

        let uid = (public_key_id as u64) << 4 | (kem_id as u64) << 2 | cipher_id as u64;
        Ok((cipher, kem, crypto_len, uid))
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

impl serde::Serialize for AllowedAlgorithms {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut seq = serializer.serialize_seq(Some(1))?;
        seq.serialize_element(&self.0)?;
        seq.end()
    }
}

struct AllowedAlgorithmsVisitor;

impl<'de> Visitor<'de> for AllowedAlgorithmsVisitor {
    type Value = AllowedAlgorithms;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a list of allowed cryptographic algorithms")
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        if let Some(bit_array) = seq.next_element()?
            && bit_array & 1 > 0
        {
            // If somehow we ever support more than 64 cryptographic algorithms, each above id 64 will be
            // appended to this sequence instead
            return Ok(AllowedAlgorithms(bit_array));
        }
        Err(A::Error::custom(
            "invalid formatting of allowed cryptographic algorithms",
        ))
    }
}
impl<'d> serde::Deserialize<'d> for AllowedAlgorithms {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'d>,
    {
        deserializer.deserialize_seq(AllowedAlgorithmsVisitor)
    }
}
