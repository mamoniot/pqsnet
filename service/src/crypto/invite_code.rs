use std::net::SocketAddr;

use crate::{crypto::NetId, device_tag::DeviceTag};


pub struct InviteCode {
    passcode: [u8; 32],
    net_id: NetId,
    tags: Vec<DeviceTag>,
    /// The device authenticates the entrance node from a certificate issued by the network key.
    /// The entrance node is responsible for relaying the device to a network admin so it can be
    /// added to the network.
    entrance_fixed_ips: Vec<SocketAddr>,
    entrance_fixed_urls: Vec<String>,
}
