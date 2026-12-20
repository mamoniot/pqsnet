use arrayvec::ArrayVec;


const MAX_ENCAPSULATION_KEY_LEN: usize = 0;

const MAX_CIPHERTEXT_LEN: usize = 0;

const MAX_SHARED_SECRET_LEN: usize = 0;

pub enum KemCtx {
    MlKem1024()
}

pub struct DecapsulationKey {}

impl psqnet_transport::KemCtx for KemCtx {
    type DecapsulationKey = DecapsulationKey;

    type EncapsulationKey = ArrayVec<u8, MAX_ENCAPSULATION_KEY_LEN>;

    type Ciphertext = ArrayVec<u8, MAX_CIPHERTEXT_LEN>;

    type SharedSecret = ArrayVec<u8, MAX_SHARED_SECRET_LEN>;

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
