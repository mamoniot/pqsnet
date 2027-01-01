use std::ops::Range;

use serde::{Deserialize, Serialize};

use crate::crypto::{AlgNo, CipherAlg, CryptoSuite, KemAlg, PublicKeyAlg};

const CIPHER_NO_RANGE: Range<usize> = 0..2;
const KEM_NO_RANGE: Range<usize> = 2..4;
const ALICE_PUBLIC_KEY_NO_RANGE: Range<usize> = 4..6;

pub type AliceSuiteNo = [u8; 6];
pub type BobSuiteNo = [u8; 2];

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllowedAlgorithms(u64);

#[derive(Debug, Clone, Copy)]
pub enum AlgError {
    DisallowedCipher,
    DisallowedKem,
    DisallowedSecretKey,
    DisallowedPublicKey,
}

impl AllowedAlgorithms {
    pub(super) fn contains(&self, alg_no: AlgNo) -> bool {
        self.0 & (1 << alg_no as u64) > 0
    }

    pub fn create_alice_suite(
        &self,
        local_secret_key: PublicKeyAlg,
        remote_public_key: Option<PublicKeyAlg>,
    ) -> Result<(CryptoSuite, AliceSuiteNo), AlgError> {
        let local_secret_key_no = local_secret_key.into();
        if !self.contains(local_secret_key_no) {
            return Err(AlgError::DisallowedSecretKey);
        }

        let cipher = CipherAlg::Aes256Gcm;
        let cipher_no = cipher.into();
        if !self.contains(cipher_no) {
            return Err(AlgError::DisallowedCipher);
        }

        let kem = KemAlg::MlKem1024;
        let kem_no = kem.into();
        if !self.contains(kem_no) {
            return Err(AlgError::DisallowedKem);
        }

        let mut suite_no = [0u8; 6];
        suite_no[CIPHER_NO_RANGE].copy_from_slice(&cipher_no.to_be_bytes());
        suite_no[KEM_NO_RANGE].copy_from_slice(&kem_no.to_be_bytes());
        suite_no[ALICE_PUBLIC_KEY_NO_RANGE].copy_from_slice(&local_secret_key_no.to_be_bytes());

        Ok((
            CryptoSuite { cipher, kem, remote_public_key, local_secret_key },
            suite_no,
        ))
    }

    pub fn create_bob_suite(
        &self,
        local_secret_key: PublicKeyAlg,
        remote_public_key: Option<PublicKeyAlg>,
        alice_suite_no: AliceSuiteNo,
    ) -> Result<(CryptoSuite, BobSuiteNo), AlgError> {
        let cipher_no = AlgNo::from_be_bytes(alice_suite_no[CIPHER_NO_RANGE].try_into().unwrap());
        let kem_no = AlgNo::from_be_bytes(alice_suite_no[KEM_NO_RANGE].try_into().unwrap());
        let alice_public_key_no = AlgNo::from_be_bytes(alice_suite_no[ALICE_PUBLIC_KEY_NO_RANGE].try_into().unwrap());

        let local_secret_key_no: AlgNo = local_secret_key.into();

        let cipher: CipherAlg = cipher_no.try_into().map_err(|_| todo!())?;
        let kem: KemAlg = kem_no.try_into().map_err(|_| todo!())?;
        let alice_public_key: PublicKeyAlg = alice_public_key_no.try_into().map_err(|_| todo!())?;

        if !self.contains(local_secret_key_no) {
            return Err(AlgError::DisallowedSecretKey);
        }
        if !self.contains(alice_public_key_no) {
            return Err(AlgError::DisallowedPublicKey);
        }
        if let Some(remote_public_key) = remote_public_key
            && remote_public_key != alice_public_key
        {
            return Err(AlgError::DisallowedPublicKey);
        }

        if !self.contains(cipher_no) {
            return Err(AlgError::DisallowedCipher);
        }

        if !self.contains(kem_no) {
            return Err(AlgError::DisallowedKem);
        }

        Ok((
            CryptoSuite {
                cipher,
                kem,
                local_secret_key,
                remote_public_key: Some(alice_public_key),
            },
            local_secret_key_no.to_be_bytes(),
        ))
    }

    pub fn update_alice_suite(&self, alice_suite: &mut CryptoSuite, bob_suite_no: BobSuiteNo) -> Result<(), AlgError> {
        let bob_public_key_no = AlgNo::from_be_bytes(bob_suite_no);
        let bob_public_key: PublicKeyAlg = bob_public_key_no.try_into().map_err(|_| todo!())?;

        if !self.contains(bob_public_key_no) {
            return Err(AlgError::DisallowedPublicKey);
        }
        if let Some(remote_public_key) = alice_suite.remote_public_key
            && remote_public_key != bob_public_key
        {
            return Err(AlgError::DisallowedPublicKey);
        }

        alice_suite.remote_public_key = Some(bob_public_key);

        Ok(())
    }
}
