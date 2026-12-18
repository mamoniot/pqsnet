
pub enum RecognizedAlgorithmId {
    Aes256 = 0,
    Shake256 = 1,
    MlKem1024 = 2,
    MlDsa87 = 3,
}

pub struct AllowedAlgorithms(u32);
