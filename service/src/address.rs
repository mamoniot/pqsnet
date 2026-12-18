use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

/// Port no is the truncated sha3-256 of my cat's name.
pub const DEFAULT_PORT_NO: u16 = 40720;

pub enum InternalEndpoint {
    Ipv4(Ipv4Addr),
    SocketV4(SocketAddrV4),
}

pub enum InternalRouting {
    Ipv4Cidr(Ipv4Cidr),
}

pub enum ExternalEndpoint {
    UdpIpAddrPort40720(IpAddr),
    // TcpIpAddrPort40720(IpAddr),
    UdpSocketAddr(SocketAddr),
    // TcpSocketAddr(SocketAddr),
    // Url(String),
}

pub struct Ipv4Cidr {
    pub address: Ipv4Addr,
    pub network_length: u8,
}
