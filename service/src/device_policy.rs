use std::time::Duration;

use crate::crypto::NetId;

pub const MIN_MTU: usize = 128;

pub const HANDSHAKE_LIFETIME: Duration = Duration::from_millis(10000);

pub const HANDSHAKE_RESEND_INTERVAL: Duration = Duration::from_millis(500);

pub const HANDSHAKE_PAUSE_RESEND: Duration = Duration::from_millis(10000 - 500);


pub struct PartialDevicePolicy {
    // remote_invite_policy: ?,
    default_relay_network: Option<NetId>,
}

pub struct DevicePolicy {
    pub default_ip_mtu: usize,
}
