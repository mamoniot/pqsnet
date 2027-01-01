use core::ops::Deref;

use crate::{DOMAIN_LEN, KDF_OUTPUT_LEN, symmetric_state::CIPHER_KEY_LEN};

pub trait KdfSuite {
    fn kdf(&mut self, domain: &[u8; DOMAIN_LEN], key_material: &[u8]) -> [u8; KDF_OUTPUT_LEN];
}

pub trait SymmetricSuite: KdfSuite {
    fn tag_len(&self) -> usize;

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

pub trait KemSuite {
    type DecapsulationKey;

    type EncapsulationKey: Deref<Target = [u8]>;

    type Ciphertext: Deref<Target = [u8]>;

    type SharedSecret: Deref<Target = [u8]>;

    fn encapsulation_key_len(&self) -> usize;

    fn kem_ciphertext_len(&self) -> usize;

    fn generate(&mut self) -> (Self::EncapsulationKey, Self::DecapsulationKey);

    #[must_use]
    fn encapsulate(&mut self, encapsulation_key: &[u8]) -> Option<(Self::Ciphertext, Self::SharedSecret)>;

    fn decapsulate(&mut self, key: Self::DecapsulationKey, ciphertext: &mut [u8]) -> Option<Self::SharedSecret>;
}

pub trait SecretKeySuite {
    type SecretKey<'a>;

    fn local_public_key_len(&self) -> usize;

    fn local_sign_len(&self) -> usize;

    fn encode<'a>(&mut self, secret_key: &mut Self::SecretKey<'a>, public_key_dest: &mut [u8]);

    fn sign<'a>(&mut self, secret_key: Self::SecretKey<'a>, domain: &[u8], data: &[u8], sign_dest: &mut [u8]);
}

pub trait PublicKeySuite {
    type PublicKey;

    fn remote_public_key_len(&self) -> usize;

    fn remote_sign_len(&self) -> usize;

    fn decode(&mut self, public_key: &[u8]) -> Option<Self::PublicKey>;

    #[must_use]
    fn verify(&mut self, key: &mut Self::PublicKey, domain: &[u8], data: &[u8], signature: &[u8]) -> bool;
}

pub trait CipherSuite: SymmetricSuite + KemSuite + SecretKeySuite + PublicKeySuite {}
