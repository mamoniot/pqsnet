use core::ops::{Deref, DerefMut};

use crate::{DOMAIN_LEN, KDF_OUTPUT_LEN, symmetric_state::CIPHER_KEY_LEN};

#[derive(Clone, Copy)]
pub struct InitCryptoLen {
    pub tag_len: usize,
    pub encapsulation_key_len: usize,
    pub kem_ciphertext_len: usize,
    pub alices_public_key_len: usize,
    pub alices_sign_len: usize,
}

#[derive(Clone, Copy)]
pub struct CryptoLen {
    pub init: InitCryptoLen,
    pub bobs_public_key_len: usize,
    pub bobs_sign_len: usize,
}

impl From<InitCryptoLen> for CryptoLen {
    fn from(init: InitCryptoLen) -> Self {
        CryptoLen {
            init,
            bobs_public_key_len: init.alices_public_key_len,
            bobs_sign_len: init.alices_sign_len,
        }
    }
}

impl From<CryptoLen> for InitCryptoLen {
    fn from(full: CryptoLen) -> Self {
        full.init
    }
}

impl Deref for CryptoLen {
    type Target = InitCryptoLen;

    fn deref(&self) -> &Self::Target {
        &self.init
    }
}

impl DerefMut for CryptoLen {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.init
    }
}

pub trait KdfCtx {
    fn kdf(&mut self, domain: &[u8; DOMAIN_LEN], key_material: &[u8]) -> [u8; KDF_OUTPUT_LEN];
}

pub trait SymmetricCtx: KdfCtx {
    fn encrypt_in_place(&mut self, key: &[u8; CIPHER_KEY_LEN], counter: u8, aad: &[u8], plaintext_and_tag: &mut [u8]);

    #[must_use]
    fn decrypt_in_place(
        &mut self,
        key: &[u8; CIPHER_KEY_LEN],
        counter: u8,
        aad: &[u8],
        ciphertext_and_tag: &mut [u8],
    ) -> bool;
}

pub trait KemCtx {
    type DecapsulationKey;

    type EncapsulationKey: Deref<Target = [u8]>;

    type Ciphertext: Deref<Target = [u8]>;

    type SharedSecret: Deref<Target = [u8]>;

    fn generate(&mut self) -> (Self::EncapsulationKey, Self::DecapsulationKey);

    #[must_use]
    fn encapsulate(&mut self, encapsulation_key: &[u8]) -> Option<(Self::Ciphertext, Self::SharedSecret)>;

    fn decapsulate(&mut self, key: Self::DecapsulationKey, ciphertext: &mut [u8]) -> Option<Self::SharedSecret>;
}

pub trait SecretKey {
    fn sign(self, domain: &[u8], data: &[u8], sign_dest: &mut [u8]);
}

pub trait PublicKey {
    #[must_use]
    fn verify(&mut self, domain: &[u8], data: &[u8], signature: &[u8]) -> bool;
}
