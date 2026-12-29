use std::ops::Range;

use crate::{
    bit_ring::{BitRing, RangeResult},
    varint::*,
};

pub const WORD_LEN: usize = 4;

pub trait InitableMem: Sized {
    type Init;
    type Alloc<'a>;

    fn malloc<'a>(alloc: Self::Alloc<'a>, len: usize) -> Option<Self>;
    unsafe fn write_exclusive_range(&self, range: Range<usize>, seg: &[u8]);
    unsafe fn take_fully_init(&self) -> Self::Init;
}

pub struct Desegmenter<M: InitableMem> {
    mem: M,
    len: usize,
    ring: BitRing,
}

pub enum NewResult<M: InitableMem> {
    Segmented(Desegmenter<M>),
    SingleSeg(Range<usize>),
    AllocFailure,
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegError {
    Segmented,
    Invalid,
    Ignore,
}

fn write_exclusive_range<M: InitableMem>(mem: &M, len: usize, seg: &[u8], off: usize, range: Range<usize>) {
    // In order to receive data that is not aligned to `WORD_LEN` we truncate this range.
    let mem_range = range.start * WORD_LEN..(range.end * WORD_LEN).min(len);
    let seg_range = mem_range.start - off..mem_range.end - off;

    unsafe {
        mem.write_exclusive_range(mem_range, &seg[seg_range]);
    }
}

impl<M: InitableMem> Desegmenter<M> {
    fn recv_mut_inner(
        &mut self,
        packet: &[u8],
        idx: &mut usize,
        off: usize,
        seg_word_len: usize,
    ) -> Result<M::Init, SegError> {
        let res = self.ring.try_insert_range_mut(off..off + seg_word_len, |r| {
            write_exclusive_range(&self.mem, self.len, &packet[*idx..], off, r);
        });

        *idx += seg_word_len * WORD_LEN;

        match res {
            RangeResult::Ok => Err(SegError::Segmented),
            RangeResult::Completed => Ok(unsafe { self.mem.take_fully_init() }),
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
            debug_assert_eq!(
                WORD_LEN, 4,
                "the word length must be 4 to guarantee no mult overflow here"
            );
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
    ) -> Result<M::Init, SegError> {
        let (off, seg_word_len, message_len) =
            Self::read_header(packet, idx, has_len, has_off, is_terminator).ok_or(SegError::Invalid)?;

        if let Some(message_len) = message_len
            && message_len != self.len
        {
            return Err(SegError::Invalid);
        }

        let res = self.ring.try_insert_range(off..off + seg_word_len, |r| {
            write_exclusive_range(&self.mem, self.len, &packet[*idx..], off, r);
        });

        *idx += seg_word_len * WORD_LEN;

        match res {
            RangeResult::Ok => Err(SegError::Segmented),
            RangeResult::Completed => Ok(unsafe { self.mem.take_fully_init() }),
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
    ) -> Result<M::Init, SegError> {
        let (off, seg_word_len, message_len) =
            Self::read_header(packet, idx, has_len, has_off, is_terminator).ok_or(SegError::Invalid)?;

        if let Some(message_len) = message_len
            && message_len != self.len
        {
            return Err(SegError::Invalid);
        }

        self.recv_mut_inner(packet, idx, off, seg_word_len)
    }

    pub fn try_new_inner<'a>(
        packet: &[u8],
        idx: &mut usize,
        has_len: bool,
        has_off: bool,
        is_terminator: bool,
        alloc: M::Alloc<'a>,
    ) -> (NewResult<M>, usize, usize) {
        let Some((off, seg_word_len, message_len)) = Self::read_header(packet, idx, has_len, has_off, is_terminator)
        else {
            return (NewResult::Invalid, 0, 0);
        };

        if let Some(message_len) = message_len {
            let seg_len = seg_word_len * WORD_LEN;
            if seg_len >= message_len {
                let ret = *idx..*idx + seg_len.min(message_len);
                *idx += seg_len;
                (NewResult::SingleSeg(ret), 0, 0)
            } else {
                let Some(mem) = M::malloc(alloc, message_len) else {
                    return (NewResult::AllocFailure, 0, 0);
                };

                let ret = Self { mem, len: message_len, ring: BitRing::new(message_len) };

                (NewResult::Segmented(ret), off, seg_word_len)
            }
        } else {
            (NewResult::Invalid, 0, 0)
        }
    }

    pub fn try_new_without_write<'a>(
        packet: &[u8],
        mut idx: usize,
        has_len: bool,
        has_off: bool,
        is_terminator: bool,
        alloc: M::Alloc<'a>,
    ) -> NewResult<M> {
        Self::try_new_inner(packet, &mut idx, has_len, has_off, is_terminator, alloc).0
    }

    pub fn try_new<'a>(
        packet: &[u8],
        idx: &mut usize,
        has_len: bool,
        has_off: bool,
        is_terminator: bool,
        alloc: M::Alloc<'a>,
    ) -> NewResult<M> {
        let mut ret = Self::try_new_inner(packet, idx, has_len, has_off, is_terminator, alloc);
        if let NewResult::Segmented(desegmenter) = &mut ret.0 {
            desegmenter.recv_mut_inner(packet, idx, ret.1, ret.2);
        }
        ret.0
    }

    pub fn skip(packet: &[u8], idx: &mut usize, has_len: bool, has_off: bool) -> Result<(), SegError> {
        let (_, seg_word_len, _) = Self::read_header(packet, idx, has_len, has_off, false).ok_or(SegError::Invalid)?;

        *idx += seg_word_len * WORD_LEN;
        Ok(())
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

unsafe impl<M: InitableMem> Send for Desegmenter<M> {}
unsafe impl<M: InitableMem> Sync for Desegmenter<M> {}

pub struct PrefixMem(Vec<u8>);

impl InitableMem for PrefixMem {
    type Init = Box<[u8]>;

    type Alloc<'a> = (&'a [u8], usize);

    fn malloc<'a>((prefix, max_len): Self::Alloc<'a>, len: usize) -> Option<Self> {
        if len > max_len {
            return None;
        }
        let mut mem = Vec::with_capacity(len + prefix.len());
        mem.extend_from_slice(prefix);
        Some(Self(mem))
    }

    unsafe fn write_exclusive_range(&self, range: Range<usize>, seg: &[u8]) {
        // This is safe because the caller guarantees that the given range is mutually exclusive
        // will all other ranges passed to this function.
        unsafe {
            let dest = self.0.as_ptr().cast_mut().add(range.start);
            std::ptr::copy_nonoverlapping(seg.as_ptr(), dest, range.len());
        }
    }

    unsafe fn take_fully_init(&self) -> Self::Init {
        // This operation is safe because the caller guarantees only one thread can reach
        // this line exactly once all segments are written.
        unsafe {
            let ptr = ((&self.0) as *const Vec<u8>).cast_mut();
            let mut ret = ptr.read();
            ptr.write(Vec::new());

            ret.set_len(ret.capacity());
            ret.into_boxed_slice()
        }
    }
}
