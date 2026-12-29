use psqnet_transport::{CryptoLen, InitCryptoLen};
use serde::{
    Deserialize, Serialize,
    de::{Error, Visitor},
    ser::SerializeSeq,
};

use crate::crypto::{PublicKey, SupportedCipher, SupportedKem, SupportedSecretKey};

pub struct AllowedAlgorithms(u64);

#[derive(Clone, Copy, PartialEq)]
pub struct CipherSuite(u64);

#[derive(Clone, Copy, PartialEq)]
pub struct AlgNo(u16);

const ALGORITHM_ANY: AlgNo = AlgNo(0);
pub const AES_256_GCM: AlgNo = AlgNo(1);
pub const ML_KEM_1024: AlgNo = AlgNo(2);
pub const ML_DSA_87: AlgNo = AlgNo(3);

#[derive(Clone, Copy)]

pub enum AlgError {
    MissingCipher,
    MissingKem,
    MissingPublicKey,
}

impl CipherSuite {
    pub fn to_bytes(self) -> [u8; 8] {
        self.0.to_be_bytes()
    }

    fn from_alg_no(cipher: AlgNo, kem: AlgNo, alice_public_key: AlgNo, bob_public_key: Option<AlgNo>) -> Self {
        Self(
            cipher.0 as u64
                | (kem.0 as u64) << 2
                | (alice_public_key.0 as u64) << 4
                | (bob_public_key.map_or_default(|n| n.0) as u64) << 6,
        )
    }
}

impl AllowedAlgorithms {
    pub fn is_allowed(&self, alg_no: AlgNo) -> bool {
        self.0 & (1 << alg_no.0 as u64) > 0
    }

    pub fn insert(self, alg_no: AlgNo) -> Self {
        Self(self.0 | 1 << alg_no.0 as u64)
    }

    pub fn remove(self, alg_no: AlgNo) -> Self {
        Self(self.0 & !(1 << alg_no.0 as u64))
    }

    pub fn alice_handshake(
        &self,
        secret_key: &SupportedSecretKey,
    ) -> Result<(SupportedCipher, SupportedKem, InitCryptoLen, CipherSuite), AlgError> {
        let alice_public_key_no = secret_key.into();
        if !self.is_allowed(alice_public_key_no) {
            return Err(AlgError::MissingPublicKey);
        }

        let cipher = SupportedCipher::Aes256Gcm();
        let cipher_no = (&cipher).into();
        if !self.is_allowed(cipher_no) {
            return Err(AlgError::MissingCipher);
        }

        let kem = SupportedKem::MlKem1024;
        let kem_no = (&kem).into();
        if !self.is_allowed(kem_no) {
            return Err(AlgError::MissingKem);
        }

        let crypto_len = InitCryptoLen {
            tag_len: cipher.tag_len(),
            encapsulation_key_len: kem.encapsulation_key_len(),
            kem_ciphertext_len: kem.ciphertext_len(),
            alices_public_key_len: secret_key.public_key_len(),
            alices_sign_len: secret_key.sign_len(),
        };

        let suite = CipherSuite::from_alg_no(cipher_no, kem_no, alice_public_key_no, None);
        Ok((cipher, kem, crypto_len, suite))
    }

    pub fn bob_handshake(
        &self,
        secret_key: &SupportedSecretKey,
        raw_alice_suite: [u8; 8],
        alice_public_key_no: Option<AlgNo>,
    ) -> Result<(SupportedCipher, SupportedKem, CryptoLen, CipherSuite), AlgError> {
        let alice_suite = u64::from_be_bytes(raw_alice_suite);

        let raw_cipher_no = AlgNo(alice_suite as u16);
        let raw_kem_no = AlgNo((alice_suite >> 2) as u16);
        let raw_alice_public_key_no = AlgNo((alice_suite >> 4) as u16);

        let bob_public_key_no = secret_key.into();

        if !self.is_allowed(raw_alice_public_key_no) {
            return Err(AlgError::MissingPublicKey);
        }
        if !self.is_allowed(bob_public_key_no) {
            return Err(AlgError::MissingPublicKey);
        }
        if let Some(no) = alice_public_key_no
            && no != raw_alice_public_key_no
        {
            return Err(AlgError::MissingPublicKey);
        }

        if !self.is_allowed(raw_cipher_no) {
            return Err(AlgError::MissingCipher);
        }

        if !self.is_allowed(raw_kem_no) {
            return Err(AlgError::MissingKem);
        }

        let cipher: SupportedCipher = raw_cipher_no.try_into().map_err(|_| AlgError::MissingCipher)?;
        let kem: SupportedKem = raw_kem_no.try_into().map_err(|_| AlgError::MissingKem)?;
        let (alices_public_key_len, alices_sign_len) =
            PublicKey::lens(raw_alice_public_key_no).ok_or(AlgError::MissingPublicKey)?;

        let crypto_len = CryptoLen {
            init: InitCryptoLen {
                tag_len: cipher.tag_len(),
                encapsulation_key_len: kem.encapsulation_key_len(),
                kem_ciphertext_len: kem.ciphertext_len(),
                alices_public_key_len,
                alices_sign_len,
            },
            bobs_public_key_len: secret_key.public_key_len(),
            bobs_sign_len: secret_key.sign_len(),
        };

        let suite = CipherSuite::from_alg_no(
            raw_cipher_no,
            raw_kem_no,
            raw_alice_public_key_no,
            Some(bob_public_key_no),
        );

        Ok((cipher, kem, crypto_len, suite))
    }
}

impl Serialize for CipherSuite {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_u64(self.0)
    }
}

impl<'d> Deserialize<'d> for CipherSuite {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'d>,
    {
        todo!()
    }
}

// impl Default for AllowedAlgorithms {
//     fn default() -> Self {
//         Self(1)
//     }
// }

// impl From<AlgNo> for AllowedAlgorithms {
//     fn from(value: AlgNo) -> Self {
//         AllowedAlgorithms(value as u64)
//     }
// }

// impl serde::Serialize for AllowedAlgorithms {
//     fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
//     where
//         S: serde::Serializer,
//     {
//         let mut seq = serializer.serialize_seq(Some(1))?;
//         seq.serialize_element(&self.0)?;
//         seq.end()
//     }
// }

// struct AllowedAlgorithmsVisitor;

// impl<'de> Visitor<'de> for AllowedAlgorithmsVisitor {
//     type Value = AllowedAlgorithms;

//     fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
//         formatter.write_str("a list of allowed cryptographic algorithms")
//     }

//     fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
//     where
//         A: serde::de::SeqAccess<'de>,
//     {
//         if let Some(bit_array) = seq.next_element()?
//             && bit_array & 1 > 0
//         {
//             // If somehow we ever support more than 64 cryptographic algorithms, each above id 64 will be
//             // appended to this sequence instead
//             return Ok(AllowedAlgorithms(bit_array));
//         }
//         Err(A::Error::custom(
//             "invalid formatting of allowed cryptographic algorithms",
//         ))
//     }
// }
// impl<'d> serde::Deserialize<'d> for AllowedAlgorithms {
//     fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
//     where
//         D: serde::Deserializer<'d>,
//     {
//         deserializer.deserialize_seq(AllowedAlgorithmsVisitor)
//     }
// }
