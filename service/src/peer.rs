use std::net::SocketAddr;

use arrayvec::ArrayVec;
use psqnet_transport::AliceInit;

pub enum Route {
    Udp(SocketAddr),
    // Tcp(SocketAddr),
}

pub enum PeerState {
    // AliceInit(AliceInit),
    // Tcp(SocketAddr),
}

pub struct Peer {
    pub routes: ArrayVec<Route, 8>,
    pub state: PeerState,
}
