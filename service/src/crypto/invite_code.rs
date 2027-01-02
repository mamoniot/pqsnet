use std::sync::Arc;

use psqnet_transport::NIST_CATEGORY_5_LEN;
// use serde::{Deserialize, Serialize};

use crate::{address::Routing, crypto::AllowedAlgorithms, device_tag::DeviceTag};

// #[derive(Serialize, Deserialize)]
#[derive(Clone)]
pub struct InviteCode {
    // #[serde(rename = "p")]
    /// This is a uniform random secret known only to the joining device and the network admins.
    /// This is used for mutual authentication of the joining device and the admins.
    pub passcode: [u8; NIST_CATEGORY_5_LEN],
    // #[serde(rename = "c")]
    /// This is a hash of passcode and the network host key. It allows the joining device
    /// to authenticate the host key.
    /// The passcode acts as a uniform random salt so that the resulting hash is immune to
    /// birthday attacks.
    /// This is used for mutual authentication of the joining device and the network
    /// entrance.
    pub netcode: [u8; NIST_CATEGORY_5_LEN],
    pub tags: Arc<[DeviceTag]>,
    /// The device authenticates the entrance node from a certificate issued by the network key.
    /// The entrance node is responsible for relaying the device to a network admin so it can be
    /// added to the network.
    pub entrance_endpoints: Arc<[Routing]>,
    pub algorithms: AllowedAlgorithms,
}
