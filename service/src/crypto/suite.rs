use arrayvec::ArrayVec;
use psqnet_transport::{CIPHER_KEY_LEN, DOMAIN_LEN, KDF_OUTPUT_LEN};
use serde::{Deserialize, Serialize, de::Visitor};

use crate::crypto::{AllowedAlgorithms, aes, mldsa87, mlkem1024};

const MAX_ENCAPSULATION_KEY_LEN: usize = mlkem1024::ENCAPSULATION_KEY_LEN;
const MAX_CIPHERTEXT_LEN: usize = mlkem1024::CIPHERTEXT_LEN;
const MAX_SHARED_SECRET_LEN: usize = mlkem1024::SHARED_SECRET_LEN;

pub type AlgNo = u16;

const AES_256_GCM: AlgNo = 1;
const ML_KEM_1024: AlgNo = 2;
const ML_DSA_87: AlgNo = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CipherAlg {
    Aes256Gcm,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KemAlg {
    MlKem1024,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PublicKeyAlg {
    MlDsa87,
}

#[derive(Clone)]
pub enum PublicKey {
    MlDsa87,
}

#[derive(Clone)]
pub struct CryptoSuite {
    pub(super) cipher: CipherAlg,
    pub(super) kem: KemAlg,
    pub(super) local_secret_key: PublicKeyAlg,
    pub(super) remote_public_key: Option<PublicKeyAlg>,
}

impl PublicKeyAlg {
    pub fn sign_len(&self) -> usize {
        match self {
            PublicKeyAlg::MlDsa87 => mldsa87::SIGN_LEN,
        }
    }

    pub fn public_key_len(&self) -> usize {
        match self {
            PublicKeyAlg::MlDsa87 => mldsa87::PUBLIC_KEY_LEN,
        }
    }
}

#[derive(Clone)]
pub enum KemDecapsulationKey {
    MlKem1024(mlkem1024::DecapsulationKey),
}

impl From<CipherAlg> for AlgNo {
    fn from(value: CipherAlg) -> AlgNo {
        match value {
            CipherAlg::Aes256Gcm => AES_256_GCM,
        }
    }
}

impl TryFrom<AlgNo> for CipherAlg {
    type Error = ();

    fn try_from(value: AlgNo) -> Result<Self, Self::Error> {
        Ok(match value {
            AES_256_GCM => CipherAlg::Aes256Gcm,
            _ => Err(())?,
        })
    }
}

impl From<KemAlg> for AlgNo {
    fn from(value: KemAlg) -> AlgNo {
        match value {
            KemAlg::MlKem1024 => ML_KEM_1024,
        }
    }
}

impl TryFrom<AlgNo> for KemAlg {
    type Error = ();

    fn try_from(value: AlgNo) -> Result<Self, Self::Error> {
        Ok(match value {
            ML_KEM_1024 => KemAlg::MlKem1024,
            _ => Err(())?,
        })
    }
}

impl From<PublicKeyAlg> for AlgNo {
    fn from(value: PublicKeyAlg) -> AlgNo {
        match value {
            PublicKeyAlg::MlDsa87 => ML_DSA_87,
        }
    }
}
impl TryFrom<AlgNo> for PublicKeyAlg {
    type Error = ();

    fn try_from(value: AlgNo) -> Result<Self, Self::Error> {
        Ok(match value {
            ML_DSA_87 => PublicKeyAlg::MlDsa87,
            _ => Err(())?,
        })
    }
}

pub struct PublicKeyVerifier<'a> {
    key: &'a mut PublicKey,
}

impl PublicKey {
    pub fn new(algorithms: AllowedAlgorithms, buf: &[u8]) -> Self {
        todo!()
    }

    pub fn to_alg(&self) -> PublicKeyAlg {
        match self {
            PublicKey::MlDsa87 => PublicKeyAlg::MlDsa87,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        todo!()
    }

    pub fn verify<'a>(&'a mut self, domain: &[u8]) -> PublicKeyVerifier<'a> {
        todo!()
    }
}

impl<'a> PublicKeyVerifier<'a> {
    pub fn write(&mut self, data: &[u8]) {
        todo!()
    }

    #[must_use]
    pub fn finish(self, signature: &[u8]) -> bool {
        todo!()
    }
}

impl Serialize for PublicKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_bytes(self.as_bytes())
    }
}

impl<'d> Deserialize<'d> for PublicKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'d>,
    {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = PublicKey;

            fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                todo!()
            }

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                todo!()
            }
        }
        deserializer.deserialize_bytes(V)
    }
}

impl psqnet_transport::KdfSuite for CryptoSuite {
    fn kdf(&mut self, domain: &[u8; DOMAIN_LEN], key_material: &[u8]) -> [u8; KDF_OUTPUT_LEN] {
        todo!()
    }
}

impl psqnet_transport::SymmetricSuite for CryptoSuite {
    fn tag_len(&self) -> usize {
        match self.cipher {
            CipherAlg::Aes256Gcm => aes::TAG_LEN,
        }
    }

    fn encrypt_in_place(&mut self, key: &[u8; CIPHER_KEY_LEN], counter: u8, aad: &[u8], plaintext_and_tag: &mut [u8]) {
        todo!()
    }

    fn decrypt_in_place(
        &mut self,
        key: &[u8; CIPHER_KEY_LEN],
        counter: u8,
        aad: &[u8],
        ciphertext_and_tag: &mut [u8],
    ) -> bool {
        todo!()
    }
}

impl psqnet_transport::KemSuite for CryptoSuite {
    type DecapsulationKey = KemDecapsulationKey;

    type EncapsulationKey = ArrayVec<u8, MAX_ENCAPSULATION_KEY_LEN>;

    type Ciphertext = ArrayVec<u8, MAX_CIPHERTEXT_LEN>;

    type SharedSecret = ArrayVec<u8, MAX_SHARED_SECRET_LEN>;

    fn encapsulation_key_len(&self) -> usize {
        match self.kem {
            KemAlg::MlKem1024 => mlkem1024::ENCAPSULATION_KEY_LEN,
        }
    }

    fn kem_ciphertext_len(&self) -> usize {
        match self.kem {
            KemAlg::MlKem1024 => mlkem1024::CIPHERTEXT_LEN,
        }
    }

    fn generate(&mut self) -> (Self::EncapsulationKey, Self::DecapsulationKey) {
        todo!()
    }

    fn encapsulate(&mut self, encapsulation_key: &[u8]) -> Option<(Self::Ciphertext, Self::SharedSecret)> {
        todo!()
    }

    fn decapsulate(&mut self, key: Self::DecapsulationKey, ciphertext: &mut [u8]) -> Option<Self::SharedSecret> {
        todo!()
    }
}

impl psqnet_transport::PublicKeySuite for CryptoSuite {
    type PublicKey = PublicKey;

    fn remote_public_key_len(&self) -> usize {
        self.remote_public_key.unwrap_or(self.local_secret_key).public_key_len()
    }

    fn remote_sign_len(&self) -> usize {
        self.remote_public_key.unwrap_or(self.local_secret_key).sign_len()
    }

    fn decode(&mut self, public_key: &[u8]) -> Option<Self::PublicKey> {
        todo!()
    }

    fn verify(&mut self, key: &mut Self::PublicKey, domain: &[u8], data: &[u8], signature: &[u8]) -> bool {
        todo!()
    }
}

impl psqnet_transport::SecretKeySuite for CryptoSuite {
    type SecretKey<'a> = &'a PublicKey;

    fn local_public_key_len(&self) -> usize {
        self.local_secret_key.public_key_len()
    }

    fn local_sign_len(&self) -> usize {
        self.local_secret_key.sign_len()
    }

    fn encode(&mut self, secret_key: &mut &PublicKey, public_key_dest: &mut [u8]) {
        todo!()
    }

    fn sign(&mut self, secret_key: &PublicKey, domain: &[u8], data: &[u8], sign_dest: &mut [u8]) {
        todo!()
    }
}

impl psqnet_transport::CipherSuite for CryptoSuite {}
