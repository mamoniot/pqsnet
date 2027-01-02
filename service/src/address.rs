use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    ops::Range,
};

use arrayvec::ArrayVec;
use serde::{Deserialize, Serialize};

/// Port no is the truncated sha3-256 of my cat's name.
pub const DEFAULT_PORT_NO: u16 = 40720;

#[derive(Clone, Serialize, Deserialize)]
pub enum Routing {
    Ipv4Udp(Ipv4Range),
    Ipv4Tcp(Ipv4Range),
    Ipv4(Ipv4Range),
}

#[derive(Serialize, Deserialize)]
pub enum Endpoint {
    Ip(SocketAddr),
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Ipv4Range {
    pub max_ports: Range<u16>,
    pub address: ArrayVec<u8, 4>,
    pub min_ports: Range<u16>,
}

impl Routing {
    pub fn is_sub_route(&self, other: &Self) -> bool {
        todo!()
    }
}
