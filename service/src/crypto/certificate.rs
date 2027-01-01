use std::{borrow::Borrow, sync::Arc, time::SystemTime};

use cbor4ii::serde::from_slice;
use serde::{Deserialize, Serialize};

use crate::{
    crypto::{AllowedAlgorithms, CryptoSuite, PublicKey, PublicKeyAlg},
    device_tag::DeviceTag,
};

const ADMIN_CERTIFICATION_DOMAIN: &[u8] = b"PSQNET_ADMIN_CERTIFICATION";
const NET_CERTIFICATE_DOMAIN: &[u8] = b"PSQNET_NETWORK_CERTIFICATION";

const CUR_CERT_VERSION: u32 = 0;

#[derive(Serialize, Deserialize)]
pub struct EncodedCert<'a>(
    #[serde(with = "serde_bytes")] &'a [u8],
    #[serde(with = "serde_bytes")] &'a [u8],
    #[serde(with = "serde_bytes")] &'a [u8],
    #[serde(with = "serde_bytes")] &'a [u8],
);

#[derive(Clone)]
pub struct OwnedCert {
    mem: Arc<[u8]>,
    admin_cert_start: usize,
    admin_sign_start: usize,
    host_sign_start: usize,
}

impl<'a> From<EncodedCert<'a>> for OwnedCert {
    fn from(value: EncodedCert<'a>) -> Self {
        let admin_cert_start = value.0.len();
        let admin_sign_start = admin_cert_start + value.1.len();
        let host_sign_start = admin_sign_start + value.2.len();
        let mut mem = Vec::with_capacity(host_sign_start + value.3.len());
        mem.extend_from_slice(value.0);
        mem.extend_from_slice(value.1);
        mem.extend_from_slice(value.2);
        mem.extend_from_slice(value.3);
        Self {
            mem: mem.into(),
            admin_cert_start,
            admin_sign_start,
            host_sign_start,
        }
    }
}

impl<'a> From<&'a OwnedCert> for EncodedCert<'a> {
    fn from(value: &'a OwnedCert) -> Self {
        EncodedCert(
            &value.mem[..value.admin_cert_start],
            &value.mem[value.admin_cert_start..value.admin_sign_start],
            &value.mem[value.admin_sign_start..value.host_sign_start],
            &value.mem[value.host_sign_start..],
        )
    }
}

#[derive(Serialize, Deserialize)]
struct AdminCert {
    no: u64,
    nb: u64,
    na: u64,
    al: AllowedAlgorithms,
    ts: Vec<DeviceTag>,
}

#[derive(Serialize, Deserialize)]
struct SerdeCert {
    no: u64,
    nb: u64,
    na: u64,
    ts: Vec<DeviceTag>,
}

struct NetCert {
    admin_no: u64,
    cert_no: u64,
    not_before: u64,
    not_after: u64,
    tags: Vec<DeviceTag>,
    algorithms: AllowedAlgorithms,
    is_admin: bool,
}

fn is_sub_tags(tags0: &[DeviceTag], tags1: &[DeviceTag]) -> bool {
    for tag0 in tags0 {
        let mut has_sub_tag = false;
        for tag1 in tags1 {
            if tag0.is_sub_tag(tag1) {
                has_sub_tag = true;
                break;
            }
        }
        if !has_sub_tag {
            return false;
        }
    }
    true
}

impl NetCert {
    pub fn admin_no(&self) -> u64 {
        self.admin_no
    }

    pub fn cert_no(&self) -> u64 {
        self.cert_no
    }

    pub fn not_before(&self) -> u64 {
        self.not_before
    }

    pub fn not_after(&self) -> u64 {
        self.not_after
    }

    pub fn tags(&self) -> &[DeviceTag] {
        &self.tags
    }

    pub fn algorithms(&self) -> &AllowedAlgorithms {
        &self.algorithms
    }

    pub fn is_admin(&self) -> bool {
        self.is_admin
    }
}

impl<'a> EncodedCert<'a> {
    fn combine_certs(
        &self,
        active_suite: &CryptoSuite,
        host_key: PublicKeyAlg,
        admin_key: PublicKeyAlg,
        device_key: PublicKeyAlg,
        is_admin: bool,
    ) -> Option<NetCert> {
        // TODO: Manage admin tags better, admins can certify new admins.
        let admin_cert: AdminCert = from_slice(self.1).ok()?;

        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |t| t.as_secs());

        if !(admin_cert.nb..=admin_cert.na).contains(&now)
            || !admin_cert.al.contains(host_key.into())
            || !admin_cert.al.contains(admin_key.into())
            || !admin_cert.al.contains(device_key.into())
            || !admin_cert.al.contains(active_suite.cipher.into())
            || !admin_cert.al.contains(active_suite.kem.into())
            || !admin_cert.al.contains(active_suite.local_secret_key.into())
            || !admin_cert.al.contains(
                active_suite
                    .remote_public_key
                    .expect("the device key should be the remote public key")
                    .into(),
            )
        {
            return None;
        }

        let device_cert: SerdeCert = from_slice(self.0).ok()?;

        if !(device_cert.nb..=device_cert.na).contains(&now) {
            return None;
        }

        if !is_sub_tags(&device_cert.ts, &admin_cert.ts) {
            return None;
        }

        Some(NetCert {
            admin_no: admin_cert.no,
            cert_no: device_cert.no,
            not_before: device_cert.nb.max(admin_cert.nb),
            not_after: device_cert.na.min(admin_cert.na),
            tags: device_cert.ts,
            algorithms: admin_cert.al,
            is_admin,
        })
    }

    pub fn authenticate_implicit(
        &self,
        active_suite: &CryptoSuite,
        host_key: &mut PublicKey,
        admin_key: &mut PublicKey,
        device_key: &mut PublicKey,
    ) -> Option<NetCert> {
        /* ADMIN PUBLIC KEY AUTHENTICATION */

        let mut verifier = host_key.verify(ADMIN_CERTIFICATION_DOMAIN);
        verifier.update(admin_key.as_bytes());
        verifier.update(self.1);
        if !verifier.finish(self.3) {
            return None;
        }

        let is_admin = constant_time_eq::constant_time_eq(device_key.as_bytes(), admin_key.as_bytes());
        if !is_admin {
            /* DEVICE PUBLIC KEY AUTHENTICATION */

            let mut verifier = admin_key.verify(NET_CERTIFICATE_DOMAIN);
            verifier.update(host_key.as_bytes());
            verifier.update(device_key.as_bytes());
            verifier.update(self.0);
            verifier.update(self.1);
            if !verifier.finish(self.2) {
                return None;
            }
        }

        self.combine_certs(
            active_suite,
            host_key.to_alg(),
            admin_key.to_alg(),
            device_key.to_alg(),
            is_admin,
        )
    }

    pub fn authenticate_admin_implicit(
        &self,
        active_suite: &CryptoSuite,
        host_key: &mut PublicKey,
        admin_key: &mut PublicKey,
    ) -> Option<NetCert> {
        /* ADMIN PUBLIC KEY AUTHENTICATION */

        let mut verifier = host_key.verify(ADMIN_CERTIFICATION_DOMAIN);
        verifier.update(admin_key.as_bytes());
        verifier.update(self.1);
        if !verifier.finish(self.3) {
            return None;
        }

        self.combine_certs(
            active_suite,
            host_key.to_alg(),
            admin_key.to_alg(),
            admin_key.to_alg(),
            true,
        )
    }
}
