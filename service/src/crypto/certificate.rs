use crate::{crypto::NetId, device_tag::DeviceTagMetadata};


pub struct NetCert {
    cert_id: u64,
    not_before: u64,
    not_after: u64,
    tags: Vec<DeviceTagMetadata>,
    admin_cert: NetAdminCert,
    admin_sign: Signature,
}

pub struct NetAdminCert {
    net_id: NetId,
    cert_id: u64,
    not_before: u64,
    not_after: u64,
    host_sign: Signature,
}
