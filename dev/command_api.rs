
pub struct DeviceId {
    public_key: [u8; 64],
}

pub struct NetId {
    host_public_key: [u8; 64],
}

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

pub struct NetCert {
    cert_id: u64,
    not_before: u64,
    not_after: u64,
    tags: Vec<DeviceTagMetadata>,
    admin_cert: NetAdminCert,
    admin_sign: Signature,
}

pub struct NetAdminCert {
    net_id: NetId,
    cert_id: u64,
    not_before: u64,
    not_after: u64,
    host_sign: Signature,
}

pub enum Command {
    Net(NetCommand),
    Device(DeviceCommand),
    Fs(FsCommand),
    Status,
}

pub enum NetCommand {
    New {
        policy: PartialNetworkPolicy,
        default_relay_network: InviteCode,
    },
    Update {
        local_net: NetId,
        policy: PartialNetworkPolicy,
    },
    Delete {
        local_net: NetId,
    },
    Get {
        local_net: NetId,
        remote_device: Option<DeviceId>,
    },
    Invite {
        local_net: NetId,
        tags: Vec<DeviceTagMetadata>,
        /// If set, the generated invite may only be used by the device with the given id.
        remote_device: Option<DeviceId>,
        secs_until_expired: u64,
        max_uses: u32,
        exchangeable: bool,
    },
    Invalidate {
        invite_code: InviteCode,
        remove: bool,
    },
    Remove {
        local_net: NetId,
        remote_device: DeviceId,
        invalidate: bool,
    },
    RemoveTags {
        local_net: NetId,
        remote_device: DeviceId,
        tags: Vec<DeviceTag>,
        invalidate: bool,
    },
}

pub enum DeviceCommand {
    Get {},
    Set {
        device_policy: PartialDevicePolicy,
    },
    Join {
        code: InviteCode,
    },
    Leave {
        remote_net: NetId,
    },
}

pub enum FsCommand {
    Share {
        local_node: DeviceId,
        directory: Path,
        write: bool,
    },
    Mount {
        local_dest: Path,
    },
    Get {
        remote_device: DeviceId,
        remote_src: Path,
        local_dest: Path,
    },
    Put {
        remote_device: DeviceId,
        local_src: Path,
        remote_dest: Path,
    },
}

pub struct PartialNetworkPolicy {}

pub struct PartialDevicePolicy {
    // remote_invite_policy: ?,
    default_relay_network: Option<NetId>,
}

pub enum DeviceTagMetadata {
    /// Relays and Entrance Nodes are the only nodes which allow anonymous nodes to connect.
    EntranceNode {
        fixed_ip: Option<SocketAddr>,
        fixed_url: Option<String>,
    },
    /// Relays and Entrance Nodes are the only nodes which allow anonymous nodes to connect.
    Relay {
        cidr: Option<Cidr>,
        fixed_ip: Option<SocketAddr>,
        fixed_url: Option<String>,
    },
    ExitNode {
        cidr: Option<Cidr>,
        snat: bool,
    },
    Endpoint {
        addr: Option<Ipv4Addr>,
    },
    Standby,
    FsDirectory,
    FsDrive,
    FsRead,
    FsWrite,
    Admin,
}

pub enum DeviceTag {
    EntranceNode,
    Relay,
    ExitNode,
    Endpoint,
    Standby,
    FsDirectory,
    FsDrive,
    FsRead,
    FsWrite,
    Admin,
}
