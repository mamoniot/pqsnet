use constant_time_eq::constant_time_eq_64;

use psqnet_transport::NIST_CATEGORY_5_HASH_LEN;

use crate::crypto::{AlgNo, ML_DSA_87, mldsa87};

#[derive(Clone, Copy)]
pub struct PublicId([u8; Self::LEN]);

pub struct PublicKey {
    id: PublicId,
    key: SupportedPublicKey,
}

enum SupportedPublicKey {
    MlDsa87(mldsa87::PublicKey),
}

pub enum DecodeError {
    UnrecognizedAlgorithm,
    Invalid,
}

impl PublicId {
    pub const LEN: usize = NIST_CATEGORY_5_HASH_LEN;

    pub fn try_from_bytes(buf: &[u8]) -> Option<Self> {
        buf.try_into().ok().map(Self)
    }
    pub fn from_bytes(buf: [u8; Self::LEN]) -> Self {
        Self(buf)
    }

    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl PartialEq for PublicId {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq_64(&self.0, &other.0)
    }
}

impl std::hash::Hash for PublicId {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl Eq for PublicId {}

impl PublicKey {
    pub fn encoding_len(&self) -> usize {
        match &self.key {
            SupportedPublicKey::MlDsa87(_) => mldsa87::PUBLIC_KEY_LEN,
        }
    }

    pub fn sign_len(&self) -> usize {
        match self.key {
            SupportedPublicKey::MlDsa87(_) => mldsa87::SIGN_LEN,
        }
    }

    pub fn decode_len(&self, encoding: &[u8]) -> Result<usize, DecodeError> {
        todo!()
    }

    pub fn decode_known_id(&self, id: PublicId, encoding: &[u8]) -> Result<Self, DecodeError> {
        todo!()
    }

    pub fn decode(&self, encoding: &[u8]) -> Result<Self, DecodeError> {
        todo!()
    }

    pub fn id(&self) -> PublicId {
        self.id
    }

    pub fn encode(&self, dest: &mut [u8]) -> usize {
        todo!()
    }

    #[must_use]
    pub fn verify(&self, ctx: &[u8], data: &[u8], sign: &[u8]) -> bool {
        todo!()
    }

    pub fn lens(algorithm_id: AlgNo) -> Option<(usize, usize)> {
        Some(match algorithm_id {
            ML_DSA_87 => (mldsa87::PUBLIC_KEY_LEN, mldsa87::SIGN_LEN),
            _ => return None,
        })
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl psqnet_transport::PublicKeySuite for PublicKey {
    fn verify(&mut self, domain: &[u8], data: &[u8], sign: &[u8]) -> bool {
        match &mut self.key {
            SupportedPublicKey::MlDsa87(key) => key.verify(domain, data, sign),
        }
    }
}
