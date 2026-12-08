use std::{pin::Pin, task::{Context, Poll}};

use crate::core::work::WorkInner;

pub type TimestampUs = u64;

pub type TimestampUnix = u64;

pub struct Work(pub(crate) WorkInner);

pub enum RouteError {
    RouteClosed,
    RouteBusy,
    RouteFull,
    RouteMtuExceeded,
    Other,
}

pub trait Runtime {
    type Route: PartialEq;

    type Sleep;

    fn send(&self, route: &Self::Route, data: &[u8]) -> Result<(), RouteError>;

    fn get_conservative_mtu(&self, route: &Self::Route) -> usize;

    fn now_microsec(&self) -> TimestampUs;

    fn secs_since_unix_epoch(&self) -> Option<TimestampUnix>;

    fn spawn(&self, work: Work);

    fn new_sleep(&self, ts_us: TimestampUs) -> Self::Sleep;

    fn poll_sleep(&self, sleep: Pin<&mut Self::Sleep>, cx: Context<'_>) -> Poll<()>;

    fn reset(&self, sleep: Pin<&mut Self::Sleep>, ts_us: TimestampUs);
}
