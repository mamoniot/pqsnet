use psqnet_transport::{NIST_CATEGORY_2_LEN, NIST_CATEGORY_5_HASH_LEN};

pub struct Sha3256 {}

impl Default for Sha3256 {
    fn default() -> Self {
        todo!()
    }
}

impl Sha3256 {
    pub fn new(domain: &[u8]) -> Self {
        Self {}
    }

    pub fn write(&mut self, data: &[u8]) {
        todo!()
    }

    pub fn finish(mut self) -> [u8; NIST_CATEGORY_2_LEN] {
        self.finish_and_reset()
    }

    pub fn finish_and_reset(&mut self) -> [u8; NIST_CATEGORY_2_LEN] {
        todo!()
    }

    #[must_use]
    pub fn compare(self, other: &[u8; NIST_CATEGORY_2_LEN]) -> bool {
        constant_time_eq::constant_time_eq_32(&self.finish(), other)
    }
}

pub struct Sha3512 {}

impl Default for Sha3512 {
    fn default() -> Self {
        todo!()
    }
}

impl Sha3512 {
    pub fn new(domain: &[u8]) -> Self {
        Self {}
    }

    pub fn write(&mut self, data: &[u8]) {
        todo!()
    }

    pub fn finish(mut self) -> [u8; NIST_CATEGORY_5_HASH_LEN] {
        self.finish_and_reset()
    }

    pub fn finish_and_reset(&mut self) -> [u8; NIST_CATEGORY_5_HASH_LEN] {
        todo!()
    }

    #[must_use]
    pub fn compare(self, other: &[u8; NIST_CATEGORY_5_HASH_LEN]) -> bool {
        constant_time_eq::constant_time_eq_64(&self.finish(), other)
    }
}
