use crate::{
    address::ExternalEndpoint,
    crypto::{AllowedAlgorithms, NetId},
    device_tag::DeviceTag,
};

pub struct InviteCode {
    passcode: [u8; 32],
    net_id: NetId,
    tags: Vec<DeviceTag>,
    /// The device authenticates the entrance node from a certificate issued by the network key.
    /// The entrance node is responsible for relaying the device to a network admin so it can be
    /// added to the network.
    pub(crate) entrance_endpoint: Vec<ExternalEndpoint>,
    algorithms: AllowedAlgorithms,
}
