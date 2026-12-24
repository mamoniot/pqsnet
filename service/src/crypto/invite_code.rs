use psqnet_transport::NIST_CATEGORY_5_LEN;

use crate::{
    address::ExternalEndpoint,
    crypto::{AllowedAlgorithms, NetId},
    device_tag::DeviceTag,
};

pub struct InviteCode {
    pub passcode: [u8; NIST_CATEGORY_5_LEN],
    pub net_id: NetId,
    pub tags: Vec<DeviceTag>,
    /// The device authenticates the entrance node from a certificate issued by the network key.
    /// The entrance node is responsible for relaying the device to a network admin so it can be
    /// added to the network.
    pub entrance_endpoints: Vec<ExternalEndpoint>,
    pub algorithms: AllowedAlgorithms,
}
