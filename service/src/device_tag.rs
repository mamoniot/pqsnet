use std::net::{Ipv4Addr, SocketAddr};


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
