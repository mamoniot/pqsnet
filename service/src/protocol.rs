use std::ops::Range;

use psqnet_transport::NIST_CATEGORY_1_LEN;
use serde::{Deserialize, Serialize};

use crate::crypto::CipherSuite;

pub type SocketId = usize;

pub type HandshakeId = u128;

pub const HANDSHAKE_ID_START: usize = 1;
pub const HANDSHAKE_ID_LEN: usize = NIST_CATEGORY_1_LEN;
pub const HANDSHAKE_ID_END: usize = HANDSHAKE_ID_START + HANDSHAKE_ID_LEN;
pub const HANDSHAKE_ID_RANGE: Range<usize> = HANDSHAKE_ID_START..HANDSHAKE_ID_END;

pub const CIPHER_SUITE_START: usize = HANDSHAKE_ID_END;
pub const CIPHER_SUITE_LEN: usize = 8;
pub const CIPHER_SUITE_END: usize = CIPHER_SUITE_START + CIPHER_SUITE_LEN;
pub const CIPHER_SUITE_RANGE: Range<usize> = CIPHER_SUITE_START..CIPHER_SUITE_END;

pub const HANDSHAKE_HEADER_END: usize = HANDSHAKE_ID_END;
pub const HANDSHAKE_HEADER_RANGE: Range<usize> = 0..HANDSHAKE_HEADER_END;
pub const MESSAGE_START: usize = CIPHER_SUITE_END;
pub const PRE_MESSAGE_START: usize = CIPHER_SUITE_START;

pub const AAD_LEN: usize = MESSAGE_START;

pub const MAX_HANDSHAKE_MESSAGE_LEN: usize = 1 << 17;

pub const SOCKET_ID_HANDSHAKE_INIT: SocketId = 0;
pub const SOCKET_ID_HANDSHAKE_REPLY: SocketId = 1;
pub const SOCKET_ID_HANDSHAKE_CONFIRM: SocketId = 2;
pub const SOCKET_ID_HANDSHAKE_FINALIZE: SocketId = 3;

#[derive(Serialize, Deserialize)]
pub struct BobInsecurePayload {
    pub suite: CipherSuite,
}
