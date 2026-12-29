use arrayvec::ArrayVec;

use crate::crypto::{AlgNo, ML_KEM_1024, mlkem1024};

const MAX_ENCAPSULATION_KEY_LEN: usize = mlkem1024::ENCAPSULATION_KEY_LEN;
const MAX_CIPHERTEXT_LEN: usize = mlkem1024::CIPHERTEXT_LEN;
const MAX_SHARED_SECRET_LEN: usize = mlkem1024::SHARED_SECRET_LEN;

pub enum SupportedKem {
    MlKem1024,
}

pub enum SupportedKemKey {
    MlKem1024(mlkem1024::DecapsulationKey),
}

pub(super) type EncapsulationKey = ArrayVec<u8, MAX_ENCAPSULATION_KEY_LEN>;

pub(super) type Ciphertext = ArrayVec<u8, MAX_ENCAPSULATION_KEY_LEN>;

pub(super) type SharedSecret = ArrayVec<u8, MAX_SHARED_SECRET_LEN>;

impl psqnet_transport::KemSuite for SupportedKem {
    type DecapsulationKey = SupportedKemKey;

    type EncapsulationKey = EncapsulationKey;

    type Ciphertext = Ciphertext;

    type SharedSecret = SharedSecret;

    fn generate(&mut self) -> (Self::EncapsulationKey, Self::DecapsulationKey) {
        match self {
            SupportedKem::MlKem1024 => mlkem1024::generate(),
        }
    }

    fn encapsulate(&mut self, encapsulation_key: &[u8]) -> Option<(Self::Ciphertext, Self::SharedSecret)> {
        match self {
            SupportedKem::MlKem1024 => mlkem1024::encapsulate(encapsulation_key),
        }
    }

    fn decapsulate(&mut self, key: Self::DecapsulationKey, ciphertext: &mut [u8]) -> Option<Self::SharedSecret> {
        match key {
            SupportedKemKey::MlKem1024(mut decapsulation_key) => decapsulation_key.decapsulate(ciphertext),
        }
    }
}

impl SupportedKem {
    pub fn encapsulation_key_len(&self) -> usize {
        match self {
            SupportedKem::MlKem1024 => mlkem1024::ENCAPSULATION_KEY_LEN,
        }
    }

    pub fn ciphertext_len(&self) -> usize {
        match self {
            SupportedKem::MlKem1024 => mlkem1024::CIPHERTEXT_LEN,
        }
    }
}

impl From<&SupportedKem> for AlgNo {
    fn from(value: &SupportedKem) -> Self {
        match value {
            SupportedKem::MlKem1024 => ML_KEM_1024,
        }
    }
}

impl TryFrom<AlgNo> for SupportedKem {
    type Error = ();

    fn try_from(value: AlgNo) -> Result<Self, Self::Error> {
        Ok(match value {
            ML_KEM_1024 => SupportedKem::MlKem1024,
            _ => return Err(()),
        })
    }
}
