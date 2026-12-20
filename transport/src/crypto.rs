use core::ops::{Deref, DerefMut};

use crate::symmetric_state::{CHAINING_KEY_LEN, CIPHER_KEY_LEN};

#[derive(Clone, Copy)]
pub struct AliceCryptoLen {
    pub tag_len: usize,
    pub encapsulation_key_len: usize,
    pub kem_ciphertext_len: usize,
    pub alices_public_key_len: usize,
    pub alices_sign_len: usize,
}

#[derive(Clone, Copy)]
pub struct FullCryptoLen {
    pub alice: AliceCryptoLen,
    pub bobs_public_key_len: usize,
    pub bobs_sign_len: usize,
}

impl From<AliceCryptoLen> for FullCryptoLen {
    fn from(alice: AliceCryptoLen) -> Self {
        FullCryptoLen {
            alice,
            bobs_public_key_len: alice.alices_public_key_len,
            bobs_sign_len: alice.alices_sign_len,
        }
    }
}

impl From<FullCryptoLen> for AliceCryptoLen {
    fn from(full: FullCryptoLen) -> Self {
        full.alice
    }
}

impl Deref for FullCryptoLen {
    type Target = AliceCryptoLen;

    fn deref(&self) -> &Self::Target {
        &self.alice
    }
}

impl DerefMut for FullCryptoLen {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.alice
    }
}

pub trait SymmetricCtx {
    fn encrypt_in_place(&mut self, key: &[u8; CIPHER_KEY_LEN], domain: u8, plaintext_and_tag: &mut [u8]);

    #[must_use]
    fn decrypt_in_place(&mut self, key: &[u8; CIPHER_KEY_LEN], domain: u8, ciphertext_and_tag: &mut [u8]) -> bool;

    fn kdf(&mut self, domain: u8, chaining_key: &[u8; CHAINING_KEY_LEN], key_material: &[u8], dest: &mut [u8]);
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
