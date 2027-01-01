use std::net::SocketAddr;

use arrayvec::ArrayVec;

pub type Routes = ArrayVec<Route, 16>;

pub enum Route {
    Udp(SocketAddr),
    // Tcp(SocketAddr),
}

pub type DocNo = u64;

pub struct RecvDoc {}

pub struct SendDoc {
    pub(crate) doc_no: DocNo,
}

pub struct Peer {
    pub routes: Routes,
    pub recv_table: Box<[RecvDoc]>,
    pub send_table: Box<[SendDoc]>,
}
