use serde::{Deserialize, Serialize};

use crate::address::Routing;

#[derive(Clone, Serialize, Deserialize)]
pub enum DeviceTag {
    #[serde(rename = "rl")]
    Relay {
        /// Entrance Nodes are the only nodes which allow anonymous nodes to connect, but those
        /// nodes are only permitted to relay to admins.
        #[serde(rename = "en")]
        entrance: bool,
        #[serde(rename = "ir")]
        internal_routing: Vec<Routing>,
        #[serde(rename = "er", default, skip_serializing_if = "Vec::is_empty")]
        external_routing: Vec<Routing>,
    },
    #[serde(rename = "xn")]
    ExitNode {
        #[serde(rename = "ir")]
        routing: Vec<Routing>,
        #[serde(rename = "sn")]
        snat: bool,
    },
    #[serde(rename = "ep")]
    Endpoint {
        #[serde(rename = "ir")]
        routing: Vec<Routing>,
    },
    #[serde(rename = "sb")]
    Standby,
    #[serde(rename = "ff")]
    FsDirectory,
    #[serde(rename = "fd")]
    FsDrive,
    #[serde(rename = "fr")]
    FsRead,
    #[serde(rename = "fw")]
    FsWrite,
}

fn is_sub_routes(ir0: &[Routing], ir1: &[Routing]) -> bool {
    for r0 in ir0 {
        let mut has_sub_route = false;
        for r1 in ir1 {
            if r0.is_sub_route(r1) {
                has_sub_route = true;
                break;
            }
        }
        if !has_sub_route {
            return false;
        }
    }
    true
}

impl DeviceTag {
    pub fn is_sub_tag(&self, other: &Self) -> bool {
        use DeviceTag::*;
        match (self, other) {
            (
                Relay { entrance: e0, internal_routing: ir0, external_routing: er0 },
                Relay { entrance: e1, internal_routing: ir1, external_routing: er1 },
            ) => (!*e0 || *e1) && is_sub_routes(ir0, ir1) && is_sub_routes(er0, er1),
            (ExitNode { routing: ir0, .. }, ExitNode { routing: ir1, .. }) => is_sub_routes(ir0, ir1),
            (Endpoint { routing: ir0 }, Endpoint { routing: ir1 }) => is_sub_routes(ir0, ir1),
            (Standby, Standby) => true,
            (FsDirectory, FsDirectory) => true,
            (FsDrive, FsDrive) => true,
            (FsRead, FsRead) => true,
            (FsWrite, FsWrite) => true,
            _ => false,
        }
    }
}
