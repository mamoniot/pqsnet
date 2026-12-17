use std::path::PathBuf;

use crate::{crypto::{DeviceId, InviteCode, NetId}, device_tag::{DeviceTag, DeviceTagMetadata}, net_policy::PartialNetworkPolicy};


pub enum Action {
    Net(NetAction),
    Device(DeviceAction),
    Fs(FsAction),
    Status,
}

pub enum NetAction {
    New {
        policy: PartialNetworkPolicy,
        default_relay_network: InviteCode,
    },
    Update {
        local_net: NetId,
        policy: PartialNetworkPolicy,
    },
    Delete {
        local_net: NetId,
    },
    Get {
        local_net: NetId,
        remote_device: Option<DeviceId>,
    },
    Invite {
        local_net: NetId,
        tags: Vec<DeviceTagMetadata>,
        /// If set, the generated invite may only be used by the device with the given id.
        remote_device: Option<DeviceId>,
        secs_until_expired: u64,
        max_uses: u32,
        exchangeable: bool,
    },
    Invalidate {
        invite_code: InviteCode,
        remove: bool,
    },
    Remove {
        local_net: NetId,
        remote_device: DeviceId,
        invalidate: bool,
    },
    RemoveTags {
        local_net: NetId,
        remote_device: DeviceId,
        tags: Vec<DeviceTag>,
        invalidate: bool,
    },
}

pub enum DeviceAction {
    Get {},
    Set {
        device_policy: PartialNetworkPolicy,
    },
    Join {
        code: InviteCode,
    },
    Leave {
        remote_net: NetId,
    },
}

pub enum FsAction {
    Share {
        local_node: DeviceId,
        directory: PathBuf,
        write: bool,
    },
    Mount {
        local_dest: PathBuf,
    },
    Get {
        remote_device: DeviceId,
        remote_src: PathBuf,
        local_dest: PathBuf,
    },
    Put {
        remote_device: DeviceId,
        local_src: PathBuf,
        remote_dest: PathBuf,
    },
}
