use std::ops::Range;

use psqnet_transport::{NIST_CATEGORY_1_LEN, NIST_CATEGORY_5_LEN};
use serde::{Deserialize, Serialize};

use crate::{crypto::EncodedCert, varint::VARINT_U8_MAX};

pub type SocketId = u32;

pub type HandshakeId = u128;

pub const HANDSHAKE_ID_START: usize = 1;
pub const HANDSHAKE_ID_LEN: usize = NIST_CATEGORY_1_LEN;
pub const HANDSHAKE_ID_END: usize = HANDSHAKE_ID_START + HANDSHAKE_ID_LEN;
pub const HANDSHAKE_ID_RANGE: Range<usize> = HANDSHAKE_ID_START..HANDSHAKE_ID_END;

pub const ALICE_CIPHER_SUITE_START: usize = HANDSHAKE_ID_END;
pub const ALICE_CIPHER_SUITE_LEN: usize = 6;
pub const ALICE_CIPHER_SUITE_END: usize = ALICE_CIPHER_SUITE_START + ALICE_CIPHER_SUITE_LEN;
pub const ALICE_CIPHER_SUITE_RANGE: Range<usize> = ALICE_CIPHER_SUITE_START..ALICE_CIPHER_SUITE_END;

pub const HANDSHAKE_HEADER_END: usize = HANDSHAKE_ID_END;
pub const HANDSHAKE_HEADER_RANGE: Range<usize> = 0..HANDSHAKE_HEADER_END;
pub const MESSAGE_START: usize = ALICE_CIPHER_SUITE_END;
pub const PRE_MESSAGE_START: usize = ALICE_CIPHER_SUITE_START;

pub const AAD_LEN: usize = MESSAGE_START;

pub const MAX_HANDSHAKE_MESSAGE_LEN: usize = 1 << 17;

pub const SOCKET_ID_HANDSHAKE_INIT: SocketId = 0;
pub const SOCKET_ID_HANDSHAKE_REPLY: SocketId = 1;
pub const SOCKET_ID_HANDSHAKE_CONFIRM: SocketId = 2;
pub const SOCKET_ID_HANDSHAKE_FINALIZE: SocketId = 3;
pub const SOCKET_ID_RESERVED_MAX: SocketId = VARINT_U8_MAX as SocketId;

#[derive(Serialize, Deserialize)]
pub enum AlicePayload {
    #[serde(rename = "je")]
    JoinNetworkThroughEntrance {
        #[serde(rename = "si")]
        socket_id: SocketId,
        #[serde(rename = "nc", with = "serde_bytes")]
        netcode: [u8; NIST_CATEGORY_5_LEN],
    },
}

#[derive(Serialize, Deserialize)]
pub enum BobPayload<'a> {
    #[serde(rename = "je")]
    JoinNetworkThroughEntrance {
        #[serde(rename = "si")]
        socket_id: SocketId,
        #[serde(rename = "hk", with = "serde_bytes")]
        host_key: &'a [u8],
        #[serde(rename = "ak", with = "serde_bytes")]
        admin_key: Option<&'a [u8]>,
        #[serde(rename = "ct")]
        raw_cert: EncodedCert<'a>,
    },
}
