use std::net::SocketAddr;

use arrayvec::ArrayVec;

pub enum Route {
    Udp(SocketAddr),
    // Tcp(SocketAddr),
}

pub enum PeerState {
    // Init(AliceState),
    // Tcp(SocketAddr),
}

pub struct Peer {
    pub routes: ArrayVec<Route, 8>,
    pub state: PeerState,
}
