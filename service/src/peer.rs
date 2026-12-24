use std::net::SocketAddr;

use arrayvec::ArrayVec;
use psqnet_transport::{AliceConfirm, AliceInit};

use crate::{
    crypto::{PublicKey, SupportedKem},
    desegmenter::Segmenter,
};

pub type Routes = ArrayVec<Route, 16>;

pub enum Route {
    Udp(SocketAddr),
    // Tcp(SocketAddr),
}

pub enum PeerState {
    AliceInit {
        handshake: AliceInit<SupportedKem, PublicKey>,
        segmenter: Segmenter,
    },
    AliceConfirm {
        handshake: AliceConfirm,
    },
}

pub type DocNo = u64;

pub struct RecvDoc {}

pub struct SendDoc {
    pub(crate) doc_no: DocNo,
}

pub struct Peer {
    pub routes: Routes,
    pub state: PeerState,
    pub recv_table: Box<[RecvDoc]>,
    pub send_table: Box<[SendDoc]>,
}
