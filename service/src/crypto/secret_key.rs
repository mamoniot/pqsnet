use crate::crypto::RecognizedAlgorithmId;

/// The size in bytes of a ML-DSA-87 Public Key.
pub const MLDSA87_PUBLIC_KEY_LEN: usize = 2592;
/// The size in bytes of a ML-DSA-87 Public Key.
pub const MLDSA87_SIGN_LEN: usize = 4627;

pub enum SupportedSecretKey {
    MlDsa87(),
}

impl SupportedSecretKey {
    pub fn public_key_len(&self) -> usize {
        match self {
            SupportedSecretKey::MlDsa87() => MLDSA87_PUBLIC_KEY_LEN,
        }
    }

    pub fn sign_len(&self) -> usize {
        match self {
            SupportedSecretKey::MlDsa87() => MLDSA87_SIGN_LEN,
        }
    }
}

impl From<&SupportedSecretKey> for RecognizedAlgorithmId {
    fn from(value: &SupportedSecretKey) -> Self {
        match value {
            SupportedSecretKey::MlDsa87() => RecognizedAlgorithmId::MlDsa87,
        }
    }
}
