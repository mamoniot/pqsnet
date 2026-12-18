use std::ops::Deref;

use crate::crypto::PublicId;

pub struct DeviceId(PublicId);

pub struct NetId(PublicId);

impl Deref for DeviceId {
    type Target = PublicId;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Deref for NetId {
    type Target = PublicId;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
