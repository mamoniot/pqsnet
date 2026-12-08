use crate::core::varint::*;


pub type SocketId = u32;
pub type DocNo = u64;

/* HANDSHAKE PAYLOAD */

mod handshake_payload;

pub(crate) use handshake_payload::*;

pub const HANDSHAKE_PAYLOAD_LEN_MAX: usize = 64;

/* FRAME VARIANTS */

pub const VARIANT_NULL_TERMINATOR: u8 = 0x0;
pub const VARIANT_PADDING: u8 = 0xFF;

/// Document Segment Frame {
/// Segment length type (2),
/// Segment is first (1),
/// Single segment document (1),
/// Document has retransmission (1),
/// Document expects reply buffer (1),
/// Document has reply buffer (1),
/// Reseverved (1) = 0,
/// Document number (i),
/// [Document length (i)],
/// [Document parent (i)],
/// [Segment offset (i)],
/// [Segment length (i)],
/// Segment data (..)
/// }
///
/// Ack eliciting.
pub const VARIANT_SEG_HAS_LEN: u8 = 0x01;
pub const VARIANT_SEG_IS_TERMINATOR: u8 = 0x02;
pub const VARIANT_SEG_HAS_TERMINATOR: u8 = 0x03;
pub const VARIANT_SEG_FLAG_IS_FIRST: u8 = 0x04;
pub const VARIANT_SEG_FLAG_HAS_SPECIAL_PARENT: u8 = 0x08;
pub const VARIANT_SEG_FLAG_HAS_DOC_LEN: u8 = 0x10;
pub const VARIANT_SEG_FLAG_IS_SINGLE_SEG: u8 = 0x20;
pub const VARIANT_SEG_FLAG_IS_CLOSED: u8 = 0x40;

pub const VARIANT_SEG_LEN_MASK: u8 = 0x03;
pub const VARIANT_SEG_ALLOC_MASK: u8 = 0x30;
pub const VARIANT_SEG_MIN: u8 = 0x01;
pub const VARIANT_SEG_MAX: u8 = 0x7F;

/// Has priority over `VARIANT_RESET_DOC`
///
/// Ack eliciting.
pub const VARIANT_CONTROL_FIN: u8 = 0x82;
pub const VARIANT_CONTROL_FIN_DRAIN: u8 = 0x82;
pub const VARIANT_CONTROL_FIN_PARENT_CLOSED: u8 = 0x82;
pub const VARIANT_CONTROL_CLOSE: u8 = 0x84;

pub const VARIANT_ACK_SINGLE: u8 = 0x80;
pub const VARIANT_ACK_RUN: u8 = 0x81;

pub const VARIANT_BYTES_MAX_INC: u8 = 0x81;

/* MISC */

pub const SOCKET_ID_INIT_MESSAGE: SocketId = 0;
pub const SOCKET_ID_REPLY_MESSAGE: SocketId = 1;
pub const SOCKET_ID_CONFIRM_MESSAGE: SocketId = 2;
pub const SOCKET_ID_RESERVED_MAX: SocketId = VARINT_U8_MAX as SocketId;

pub const HANDSHAKE_ID_LEN: usize = u128::BITS as usize / 8;
pub const HANDSHAKE_ID_SOCKET_ID_INC: u128 = 1 << (u128::BITS - 8);
pub const HANDSHAKE_ID_SOCKET_INIT: u128 = (SOCKET_ID_INIT_MESSAGE as u128) << (u128::BITS - 8);
pub const HANDSHAKE_ID_SOCKET_REPLY: u128 = (SOCKET_ID_REPLY_MESSAGE as u128) << (u128::BITS - 8);
pub const HANDSHAKE_ID_SOCKET_CONFIRM: u128 = (SOCKET_ID_CONFIRM_MESSAGE as u128) << (u128::BITS - 8);
pub const HANDSHAKE_ID_MASK: u128 = u128::MAX >> 8;

// TODO: Keep alive, explicit congestion, data blocked, connection close.

pub const MIN_FRAME_APPEND_LEN: usize = 16;
pub const MAX_SEG_HEADER_LEN: usize = 1 + 8 + 8 + 8 + 8 + 4;
pub const MIN_SEG_HEADER_LEN: usize = 1 + 1 + 1;
pub const MIN_SEG_DATA_LEN: usize = 16;
pub const MIN_MTU: usize = MAX_SEG_HEADER_LEN + MIN_SEG_DATA_LEN;

pub const HEADER_LEN: usize = 8;
pub const FOOTER_LEN: usize = 16;

pub const MILLISEC_US: u64 = 1000;
pub const SECOND_US: u64 = MILLISEC_US * 1000;
pub const MINUTE_US: u64 = SECOND_US * 60;
pub const HOUR_US: u64 = MINUTE_US * 60;

pub const HANDSHAKE_TIMEOUT_US: u64 = MINUTE_US * 5;
