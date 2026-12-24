use std::{
    mem::size_of, ops::Range, sync::atomic::{AtomicU32, Ordering},
};

use crossbeam::utils::CachePadded;

const CACHE_U32_LEN: usize = size_of::<CachePadded<AtomicU32>>().next_power_of_two() / 4;

const RING_LOOKAHEAD: usize = 1 << 13;
const COUNTER_LOOKAHEAD: usize = 1 << 10;

pub struct BitRing {
    buf: Box<[AtomicU32]>,
    cap: usize,
    finish_count: u32,
    finished_count: AtomicU32,
}

pub struct CounterRing {
    buf: [AtomicU32; COUNTER_LOOKAHEAD],
}

pub enum InsertResult {
    New,
    Old,
    Completed,
    TooLarge,
    ExceedsCap,
}

impl BitRing {
    pub fn new(cap: usize) -> Self {
        debug_assert!(cap > 0);
        let mem_cap = cap.min(RING_LOOKAHEAD).div_ceil(CACHE_U32_LEN) * CACHE_U32_LEN;
        let mut buf = Vec::with_capacity(mem_cap);
        for _ in 0..mem_cap {
            buf.push(AtomicU32::new(0));
        }

        let finish_count = mem_cap.min(cap) as u32;
        Self {
            buf: buf.into_boxed_slice(),
            cap,
            finish_count,
            finished_count: AtomicU32::new(0),
        }
    }

    pub fn capacity(&self) -> usize {
        self.cap
    }

    pub fn try_insert(&self, key: usize) -> InsertResult {
        if key >= self.cap {
            return InsertResult::ExceedsCap;
        }
        let cache_len = self.buf.len() / CACHE_U32_LEN;
        let high = key / cache_len;
        let cache_idx = key % cache_len;
        let count = (high / CACHE_U32_LEN) as u32;
        let inner_idx = high % CACHE_U32_LEN;
        let idx = (cache_idx * CACHE_U32_LEN) + inner_idx;

        if let Err(pre) = self.buf[idx].compare_exchange(count, count + 1, Ordering::Relaxed, Ordering::Relaxed) {
            if pre < count {
                InsertResult::TooLarge
            } else {
                InsertResult::Old
            }
        } else if key >= self.cap - self.finish_count as usize
            && self.finished_count.fetch_add(1, Ordering::Relaxed) + 1 == self.finish_count
        {
            InsertResult::Completed
        } else {
            InsertResult::New
        }
    }

    pub fn try_insert_range(&self, mut keys: Range<usize>, mut on_new: impl FnMut(Range<usize>)) -> bool {
        keys.end = keys.end.max(self.cap);

        let mut finished = 0;
        let mut start = None;

        let cache_len = self.buf.len() / CACHE_U32_LEN;
        for key in keys.clone() {
            let high = key / cache_len;
            let cache_idx = key % cache_len;
            let count = (high / CACHE_U32_LEN) as u32;
            let inner_idx = high % CACHE_U32_LEN;
            let idx = (cache_idx * CACHE_U32_LEN) + inner_idx;

            if let Err(pre) = self.buf[idx].compare_exchange(count, count + 1, Ordering::Relaxed, Ordering::Relaxed) {
                if let Some(start) = start.take() {
                    on_new(start..key)
                }
                if pre < count {
                    break;
                }
            } else {
                finished += (key >= self.cap - self.finish_count as usize) as u32;
                start.get_or_insert(key);
            }
        }
        if let Some(start) = start.take() {
            on_new(start..keys.end)
        }
        finished > 0 && self.finished_count.fetch_add(finished, Ordering::Relaxed) + finished == self.finish_count
    }
}

impl Default for CounterRing {
    fn default() -> Self {
        Self {
            buf: std::array::from_fn(|_| AtomicU32::new(0))
        }
    }
}

impl CounterRing {
    pub fn try_insert(&self, counter: u32) -> bool {
        let cache_len = (self.buf.len() / CACHE_U32_LEN) as u32;
        let high = counter / cache_len;
        let cache_idx = counter % cache_len;
        let inner_idx = high % CACHE_U32_LEN as u32;
        let count = high / CACHE_U32_LEN as u32;
        let idx = (cache_idx * CACHE_U32_LEN as u32) + inner_idx;

        self.buf[idx as usize].fetch_max(count, Ordering::Relaxed) > count
    }
}
