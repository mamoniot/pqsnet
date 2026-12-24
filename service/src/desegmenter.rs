use std::{
    cell::UnsafeCell,
    ops::{DerefMut, Range},
    sync::Arc,
};

use crate::{
    bit_ring::{BitRing, RangeResult},
    device_policy::MIN_MTU,
    varint::*,
};

pub struct Desegmenter<M: DerefMut<Target = [u8]>> {
    mem: UnsafeCell<Option<M>>,
    len: usize,
    ring: BitRing,
}

const WORD_LEN: usize = 4;

pub enum NewResult<M: DerefMut<Target = [u8]>> {
    Segmented(Desegmenter<M>),
    SingleSeg(Range<usize>),
    MissingLen,
    AllocFailure,
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegError {
    Segmented,
    Invalid,
    Ignore,
}

#[derive(Clone)]
pub struct Segmenter {
    message: Arc<[u8]>,
    max_packet_len: usize,
}

pub struct SegmentIter<'a> {
    seg: &'a Segmenter,
    i: usize,
}

fn write_exclusive_range<M: DerefMut<Target = [u8]>>(
    mem: &UnsafeCell<Option<M>>,
    seg: &[u8],
    off: usize,
    range: Range<usize>,
) {
    let mem = unsafe { (&mut *mem.get()).as_deref_mut().unwrap_unchecked() };
    // In order to receive data that is not aligned to `WORD_LEN` we truncate this range.
    let mem_range = range.start * WORD_LEN..(range.end * WORD_LEN).min(mem.len());
    let seg_range = mem_range.start - off..mem_range.end - off;
    mem[mem_range].copy_from_slice(&seg[seg_range]);
}

impl<M: DerefMut<Target = [u8]>> Desegmenter<M> {
    fn recv_mut_inner(
        &mut self,
        packet: &[u8],
        idx: &mut usize,
        off: usize,
        seg_word_len: usize,
    ) -> Result<M, SegError> {
        let res = self.ring.try_insert_range_mut(off..off + seg_word_len, |r| {
            write_exclusive_range(&self.mem, &packet[*idx..], off, r);
        });

        *idx += seg_word_len * WORD_LEN;

        match res {
            RangeResult::Ok => Err(SegError::Segmented),
            RangeResult::Completed => Ok(unsafe { (&mut *self.mem.get()).take().unwrap_unchecked() }),
            RangeResult::TooLarge => Err(SegError::Ignore),
        }
    }

    /// Message Segment {
    /// [Message length (i)],
    /// [Segment offset (i)],
    /// [Segment length (i)],
    /// Segment data (..)
    /// }
    /// If this function returns `Some` then `idx` will be set to the start of the data section of
    /// the current segment within this packet.
    /// If this function returns `None` then `idx` may have been incremented, but only by any amount
    /// such that `*idx <= packet.len()`.
    ///
    /// `seg_word_len` is allowed to be above the length of mem because it is clamped during the
    /// call to `try_insert_range`.
    #[inline]
    fn read_header(
        packet: &[u8],
        idx: &mut usize,
        has_len: bool,
        has_off: bool,
        is_terminator: bool,
    ) -> Option<(usize, usize, Option<usize>)> {
        let message_len = if has_len {
            Some(varusize_try_read(packet, idx)?)
        } else {
            None
        };

        let off = if has_off { varusize_try_read(packet, idx)? } else { 0 };

        let seg_word_len;
        let seg_len;
        if is_terminator {
            // We ignore any padding in the packet that goes above the word len above.
            seg_word_len = (packet.len() - *idx) / WORD_LEN;
            seg_len = seg_word_len * WORD_LEN;
        } else {
            seg_word_len = varusize_try_read(packet, idx)?;
            debug_assert_eq!(WORD_LEN, 4, "the word length must be 4 to guarantee no mult overflow");
            seg_len = seg_word_len * WORD_LEN;
            // Avoid packet buffer overflow.
            if idx.checked_add(seg_len)? > packet.len() {
                return None;
            }
        }

        let seg_end = off.checked_add(seg_len)?;

        if let Some(message_len) = message_len
            && seg_end > message_len
        {
            return None;
        }

        Some((off, seg_word_len, message_len))
    }

    pub fn recv(
        &self,
        packet: &[u8],
        idx: &mut usize,
        has_len: bool,
        has_off: bool,
        is_terminator: bool,
    ) -> Result<M, SegError> {
        let (off, seg_word_len, message_len) =
            Self::read_header(packet, idx, has_len, has_off, is_terminator).ok_or(SegError::Invalid)?;

        if let Some(message_len) = message_len
            && message_len != self.len
        {
            return Err(SegError::Invalid);
        }

        let res = self.ring.try_insert_range(off..off + seg_word_len, |r| {
            write_exclusive_range(&self.mem, &packet[*idx..], off, r);
        });

        *idx += seg_word_len * WORD_LEN;

        match res {
            RangeResult::Ok => Err(SegError::Segmented),
            RangeResult::Completed => Ok(unsafe { (&mut *self.mem.get()).take().unwrap_unchecked() }),
            RangeResult::TooLarge => Err(SegError::Ignore),
        }
    }

    pub fn recv_mut(
        &mut self,
        packet: &[u8],
        idx: &mut usize,
        has_len: bool,
        has_off: bool,
        is_terminator: bool,
    ) -> Result<M, SegError> {
        let (off, seg_len, message_len) =
            Self::read_header(packet, idx, has_len, has_off, is_terminator).ok_or(SegError::Invalid)?;

        if let Some(message_len) = message_len
            && message_len != self.len
        {
            return Err(SegError::Invalid);
        }

        self.recv_mut_inner(packet, idx, off, seg_len)
    }

    pub fn try_new(
        packet: &[u8],
        idx: &mut usize,
        has_len: bool,
        has_off: bool,
        is_terminator: bool,
        alloc: impl FnOnce(usize) -> Option<M>,
    ) -> NewResult<M> {
        let Some((off, seg_len, message_len)) = Self::read_header(packet, idx, has_len, has_off, is_terminator) else {
            return NewResult::Invalid;
        };

        if let Some(message_len) = message_len {
            if seg_len == message_len {
                let j = *idx + seg_len;
                let ret = *idx..j;
                *idx = j;
                NewResult::SingleSeg(ret)
            } else {
                let Some(mem) = alloc(message_len) else {
                    return NewResult::AllocFailure;
                };
                debug_assert_eq!(mem.len(), message_len, "incorrect allocation length");

                let mut ret = Self {
                    mem: UnsafeCell::new(Some(mem)),
                    len: message_len,
                    ring: BitRing::new(message_len),
                };

                let _res = ret.recv_mut_inner(packet, idx, off, seg_len);
                debug_assert!(_res.is_err());

                NewResult::Segmented(ret)
            }
        } else {
            NewResult::MissingLen
        }
    }

    pub fn try_single_seg(
        packet: &[u8],
        idx: &mut usize,
        has_len: bool,
        has_off: bool,
        is_terminator: bool,
    ) -> Result<Range<usize>, SegError> {
        let (_, seg_len, message_len) =
            Self::read_header(packet, idx, has_len, has_off, is_terminator).ok_or(SegError::Invalid)?;

        if let Some(message_len) = message_len
            && seg_len == message_len
        {
            let j = *idx + seg_len;
            let ret = *idx..j;
            *idx = j;
            Ok(ret)
        } else {
            Err(SegError::Segmented)
        }
    }
}

impl Segmenter {
    /// Creates a `Segmenter` that iterates over the given `message` broken up into packets that at most
    /// `mtu` in length. Each of these packets contains a header and a segment of
    /// `message`. This segmentation scheme is deterministic and allows a `Desegmenter` to
    /// reconstruct the original message after receiving all packets from the return value `Segmenter`
    pub fn new_handshake(mut message: Vec<u8>, header_len: usize, mtu: usize) -> Self {
        let message_len = message.len() - header_len;
        debug_assert!(mtu >= MIN_MTU);

        let message_len_len = varusize_len(message_len);
        let max_header_len = header_len + message_len_len + message_len_len;
        debug_assert!(max_header_len < MIN_MTU);

        let plpmtu = mtu - max_header_len;
        let total_segs = message_len.div_ceil(plpmtu);
        let max_packet_len = (message_len.div_ceil(total_segs) + max_header_len).min(mtu);

        let full_len = max_packet_len * total_segs;
        let mut seg_start = full_len - message_len;
        message.resize(full_len, 0);
        message.copy_within(header_len..header_len + message_len, seg_start);

        let mut message_i = 0;
        let mut seg_off = 0;

        loop {
            // Construct the header.
            let message_j = message_i + max_packet_len;
            message.copy_within(0..header_len, message_i);
            message_i += header_len;
            varusize_write(&mut message[message_i..], message_len);
            message_i += message_len_len;
            varusize_write(&mut message[message_i..], seg_off);
            message_i += varusize_len(seg_off);

            // Affix the body.
            let seg_len = message_j - message_i;
            let seg_end = seg_start + seg_len;
            if seg_end >= message.len() {
                let seg_rem = message.len() - seg_start;

                message.copy_within(seg_start.., message_i);
                message.resize(message_i + seg_rem, 0);
                return Self { message: message.into(), max_packet_len };
            } else {
                message.copy_within(seg_start..seg_end, message_i);
                message_i = message_j;
                seg_start = seg_end;
                seg_off += seg_len;
            }
        }
    }
}

impl<'a> IntoIterator for &'a Segmenter {
    type Item = &'a [u8];

    type IntoIter = SegmentIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        SegmentIter { seg: self, i: 0 }
    }
}

impl<'a> Iterator for SegmentIter<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        todo!()
    }
}
