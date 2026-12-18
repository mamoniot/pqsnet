use crate::address::{ExternalEndpoint, InternalEndpoint, InternalRouting};

pub enum DeviceTagMetadata {
    /// Relays and Entrance Nodes are the only nodes which allow anonymous nodes to connect.
    EntranceNode {
        external_endpoints: Vec<ExternalEndpoint>,
    },
    /// Relays and Entrance Nodes are the only nodes which allow anonymous nodes to connect.
    Relay {
        routing: Vec<InternalRouting>,
        external_endpoints: Vec<ExternalEndpoint>,
    },
    ExitNode {
        routing: Vec<InternalRouting>,
        snat: bool,
    },
    Endpoint {
        internal_endpoints: Vec<InternalEndpoint>,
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
