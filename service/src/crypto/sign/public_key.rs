use constant_time_eq::constant_time_eq_64;

pub const COLLISION_RESISITANCE_NIST3_LEN: usize = 32;
pub const COLLISION_RESISITANCE_NIST4_LEN: usize = 48;
pub const COLLISION_RESISITANCE_NIST5_LEN: usize = 64;

#[derive(Clone, Copy)]
pub struct PublicId([u8; COLLISION_RESISITANCE_NIST5_LEN]);

pub struct PublicKey {
    id: PublicId,
    key: SupportedPublicKey,
}

enum SupportedPublicKey {
    MlDsa87(),
}

pub enum DecodeError {
    UnrecognizedAlgorithm,
    Invalid,
}

impl PublicId {
    pub const LEN: usize = COLLISION_RESISITANCE_NIST5_LEN;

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
        (self.0[..COLLISION_RESISITANCE_NIST3_LEN]).hash(state);
    }
}


impl Eq for PublicId {}

impl PublicKey {
    pub fn encoding_len(&self) -> usize {
        match self.key {
            SupportedPublicKey::MlDsa87() => todo!(),
        }
    }

    pub fn sign_len(&self) -> usize {
        match self.key {
            SupportedPublicKey::MlDsa87() => todo!(),
        }
    }

    pub fn decode_len(&self, encoding: &[u8]) -> Result<usize, DecodeError> {
        todo!()
    }

    pub fn decode_known_id(&self, id: PublicId, encoding: &[u8]) -> Result<(Self, usize), DecodeError> {
        todo!()
    }

    pub fn decode(&self, encoding: &[u8]) -> Result<(Self, usize), DecodeError> {
        todo!()
    }

    pub fn id(&self) -> PublicId {
        todo!()
    }

    pub fn encode(&self, dest: &mut [u8]) -> usize {
        todo!()
    }

    #[must_use]
    pub fn verify(&self, ctx: &[u8], data: &[u8], sign: &[u8]) -> bool {
        todo!()
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}
