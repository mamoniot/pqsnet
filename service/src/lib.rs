pub mod varint;

pub mod crypto;

pub mod protocol;

pub mod bit_ring;

pub mod desegmenter;

pub mod address;

pub mod device_tag;

pub mod net_policy;

pub mod peer;

pub mod device_policy;

pub mod device;

// #[macro_export]
macro_rules! debug_unreachable {
    ($name: expr) => {
        tracing::error!($name);
        debug_assert!(false, $name);
    };
}
pub(crate) use debug_unreachable;
