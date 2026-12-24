use crate::crypto::NetId;

pub const MIN_MTU: usize = 128;

pub struct PartialDevicePolicy {
    // remote_invite_policy: ?,
    default_relay_network: Option<NetId>,
}

pub struct DevicePolicy {
    pub default_ip_mtu: usize,
}
