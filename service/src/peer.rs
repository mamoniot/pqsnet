use std::net::SocketAddr;

use arrayvec::ArrayVec;
use bytes::Bytes;
use psqnet_transport::{AliceConfirm, AliceInit};

use crate::crypto::{PublicKey, SupportedKem};

pub enum Route {
    Udp(SocketAddr),
    // Tcp(SocketAddr),
}

pub enum PeerState {
    AliceInit {
        handshake: AliceInit<SupportedKem, PublicKey>,
        full_message: Bytes,
    },
    AliceConfirm {
        handshake: AliceConfirm,
    },
}

pub struct Peer {
    pub routes: ArrayVec<Route, 8>,
    pub state: PeerState,
}
