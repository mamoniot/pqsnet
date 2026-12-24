use std::ops::Range;

pub type SocketId = u32;

pub type HandshakeId = u128;

pub type AlgorithmUid = u64;

pub const HANDSHAKE_ID_START: usize = 1;
pub const HANDSHAKE_ID_END: usize = HANDSHAKE_ID_START + 16;
pub const HANDSHAKE_ID_RANGE: Range<usize> = HANDSHAKE_ID_START..HANDSHAKE_ID_END;

pub const ALGORITHM_UID_START: usize = HANDSHAKE_ID_END;
pub const ALGORITHM_UID_RANGE: Range<usize> = ALGORITHM_UID_START..MESSAGE_START;

pub const MESSAGE_START: usize = ALGORITHM_UID_START + 8;

pub const AAD_LEN: usize = MESSAGE_START;
