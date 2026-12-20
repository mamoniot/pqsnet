use crate::{
    crypto::{DeviceId, NetId},
    device_tag::DeviceTagMetadata,
};

pub struct NetCert {
    device_id: DeviceId,
    cert_id: u64,
    not_before: u64,
    not_after: u64,
    tags: Vec<DeviceTagMetadata>,
    admin_cert: NetAdminCert,
    admin_sign: Box<[u8]>,
}

pub struct NetAdminCert {
    net_id: NetId,
    admin_id: DeviceId,
    cert_id: u64,
    not_before: u64,
    not_after: u64,
    host_sign: Box<[u8]>,
}
