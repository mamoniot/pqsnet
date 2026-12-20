/// The size in bytes of a ML-DSA-87 Public Key.
pub const PUBLIC_KEY_LEN: usize = 2592;
/// The size in bytes of a ML-DSA-87 Public Key.
pub const SIGN_LEN: usize = 4627;

pub struct SecretKey {
}

pub struct PublicKey {
}

impl SecretKey {
    fn sign(&self, ctx: &[u8], data: &[u8]) -> [u8; SIGN_LEN] {
        todo!()
    }
}

impl PublicKey {
    fn decode(public_key: [u8; PUBLIC_KEY_LEN]) -> Option<Self> {
        todo!()
    }

    #[must_use]
    fn verify(&self, ctx: &[u8], data: &[u8], signature: &[u8; SIGN_LEN]) -> bool {
        todo!()
    }
}
