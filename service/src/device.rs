use std::{
    collections::HashMap,
    ops::Deref,
    sync::{
        Arc, OnceLock, RwLock, Weak,
        atomic::{AtomicUsize, Ordering},
    },
};

use cbor4ii::serde::{from_slice, to_vec};
use dashmap::{DashMap, Entry};
use psqnet_transport::{AliceConfirm, AliceInit, AliceReply, BobInit, BobReply, NIST_CATEGORY_5_LEN};
use rand::RngExt;
use tokio::{
    spawn,
    sync::oneshot,
    time::{Instant, interval, sleep_until},
};
use tracing::{debug, trace, warn};

use crate::{
    address::Endpoint,
    crypto::{
        AlgError, AllowedAlgorithms, CryptoSuite, InviteCode, OwnedCert, PublicKey, domain::NETCODE, rng::SecureRng,
        sha3::Sha3256,
    },
    debug_unreachable,
    desegmenter::{Desegmenter, NewResult, PrefixMem, SegError, WORD_LEN},
    device_policy::*,
    peer::Peer,
    protocol::*,
    varint::*,
};

pub type KeyNo = u32;

#[derive(Clone)]
pub struct Device(Arc<DeviceInner>);

impl Deref for Device {
    type Target = DeviceInner;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

struct EntranceNet {
    host_key: PublicKey,
    admin_key: Option<PublicKey>,
    self_cert: OwnedCert,
}

enum SocketState {
    Reserved,
    Open(Arc<Peer>, KeyNo),
}

pub struct DeviceInner {
    pub(crate) secret_key: PublicKey,
    // pub(crate) peers: HashMap<DeviceId, Arc<Peer>>,
    handshakes: DashMap<u128, (HandshakeState, usize)>,
    pub(crate) handshake_count: AtomicUsize,
    sockets: DashMap<SocketId, SocketState>,
    total_open_sockets: AtomicUsize,
    pub(crate) policy: DevicePolicy,
    entrance_algorithms: AllowedAlgorithms,

    entrance_nets: RwLock<HashMap<[u8; NIST_CATEGORY_5_LEN], EntranceNet>>,
}

struct BobSending {
    reply: Box<[u8]>,
    state_rx: oneshot::Receiver<()>,
}

struct AliceSending {
    confirm: Box<[u8]>,
    state_rx: oneshot::Receiver<()>,
}

enum HandshakeState {
    Cooldown,
    AliceInit {
        desegmenter: OnceLock<Option<Desegmenter<PrefixMem>>>,
        payload: Arc<[u8]>,
        invite_code: InviteCode,
        socket: ReservedSocket,
        state: AliceInit<CryptoSuite>,
        sending_tx: oneshot::Sender<AliceSending>,
    },
    AliceConfirm {
        desegmenter: OnceLock<Option<Desegmenter<PrefixMem>>>,
        invite_code: InviteCode,
        state: AliceConfirm<CryptoSuite>,
        state_tx: oneshot::Sender<()>,
    },
    BobInit {
        desegmenter: Option<Desegmenter<PrefixMem>>,
        sending_tx: oneshot::Sender<BobSending>,
    },
    BobReply {
        desegmenter: OnceLock<Option<Desegmenter<PrefixMem>>>,
        state: BobReply<CryptoSuite>,
        state_tx: oneshot::Sender<()>,
    },
}

pub enum JoinError {
    TODO,
}

pub struct ReservedSocket {
    id: SocketId,
    device: Weak<DeviceInner>,
}

impl ReservedSocket {
    fn id(&self) -> SocketId {
        self.id
    }
}

impl Drop for ReservedSocket {
    fn drop(&mut self) {
        if let Some(device) = self.device.upgrade() {
            device.total_open_sockets.fetch_sub(1, Ordering::Relaxed);
            device.sockets.remove(&self.id);
        }
    }
}

impl From<AlgError> for JoinError {
    fn from(value: AlgError) -> Self {
        todo!()
    }
}

macro_rules! recv_segmented {
    ($name: literal, $handshake_id: ident, $packet: ident, $idx: ident, $entry: ident, $desegmenter: ident, $state: expr, $f: expr) => {
        let mut single_seg = None;
        let mut was_init = false;
        let desegmenter = $desegmenter.get_or_init(|| {
            was_init = true;

            let prefix: &[u8] = &[];
            let res = Desegmenter::try_new_without_write(
                $packet,
                *$idx,
                true,
                true,
                true,
                (prefix, MAX_HANDSHAKE_MESSAGE_LEN),
            );
            match res {
                NewResult::Segmented(desegmenter) => Some(desegmenter),
                NewResult::SingleSeg(range) => {
                    single_seg = Some(range);
                    None
                }
                NewResult::AllocFailure => {
                    warn!(
                        $handshake_id,
                        concat!("handshake ", $name, " was ignored for being too large")
                    );
                    None
                }
                NewResult::Invalid => {
                    warn!(
                        $handshake_id,
                        concat!("handshake ", $name, " fragment was ignored for being invalid")
                    );
                    None
                }
            }
        });

        if let Some(desegmenter) = desegmenter {
            let res = desegmenter.recv($packet, $idx, true, true, true);
            let state = $state.clone();
            drop($entry);

            match res {
                Ok(mut message) => {
                    $f(state, &mut message[..]);
                }
                Err(SegError::Ignore) => {
                    debug!($handshake_id, concat!("ignored handshake ", $name, " fragment"));
                }
                Err(SegError::Invalid) => {
                    warn!(
                        $handshake_id,
                        concat!("received invalid handshake ", $name, " fragment")
                    );
                }
                Err(SegError::Segmented) => {
                    trace!(
                        $handshake_id,
                        concat!("received incomplete handshake ", $name, " fragment")
                    );
                }
            }
        } else if let Some(range) = single_seg {
            let state = $state.clone();
            drop($entry);

            $f(state, &mut $packet[range]);
        } else if !was_init {
            trace!(
                $handshake_id,
                concat!("ignored out of order handshake ", $name, " fragment")
            );
        }
    };
}

impl Device {
    fn insert_socket(&self, reserved_socket: ReservedSocket, peer: Arc<Peer>, key_no: KeyNo) {
        let id = reserved_socket.id;
        std::mem::forget(reserved_socket);

        self.sockets.insert(id, SocketState::Open(peer, key_no));
    }

    fn reserve_socket(&self) -> ReservedSocket {
        loop {
            let total = self.total_open_sockets.load(Ordering::Relaxed);
            let r = if total <= VARINT_U16_MAX as usize / 2 {
                VARINT_U8_MAX as SocketId + 1..VARINT_U16_MAX as SocketId + 1
            } else {
                VARINT_U16_MAX as SocketId + 1..VARINT_U32_MAX as SocketId + 1
            };

            let socket_id = SecureRng.random_range(r);
            if let Entry::Vacant(entry) = self.sockets.entry(socket_id) {
                self.total_open_sockets.fetch_add(1, Ordering::Relaxed);
                entry.insert(SocketState::Reserved);
                return ReservedSocket { id: socket_id, device: Arc::downgrade(&self.0) };
            }
        }
    }

    fn send_message_fragments(&self, mtu: usize, packet: &mut Vec<u8>, message: &[u8]) {
        let header_len = packet.len();
        // We send the full message every time since the destination cannot ack individual fragments
        // since individual fragments don't have authentication.
        let mut i = 0;
        while i * WORD_LEN < message.len() {
            // TODO: Add the option to pad every packet to a full mtu.
            let start = i * WORD_LEN;

            varusize_write(&mut *packet, i);

            let plpmtw = (mtu - packet.len()) / WORD_LEN;
            let end = start + plpmtw * WORD_LEN;

            packet.extend_from_slice(&message[start..end.min(message.len())]);

            todo!("send");

            i += plpmtw;
        }
        // This should always shrink `packet` back to its size at initial call time.
        packet.resize(header_len, 0);
    }

    fn spawn_bob_handshake_monitor(&self, handshake_id: u128, mut sending_rx: oneshot::Receiver<BobSending>) {
        let start_ts = Instant::now();
        let clone = self.clone();
        spawn(async move {
            let expiry = start_ts + HANDSHAKE_LIFETIME;
            let sleep = sleep_until(expiry);
            let BobSending { reply, mut state_rx } = tokio::select! {
                () = sleep => {
                    /* HANDSHAKE STATE WRITE */

                    // This handshake has expired so delete it.
                    let _ = clone.handshakes.remove(&handshake_id);
                    return;
                }
                res = (&mut sending_rx) => {
                    match res {
                        Ok(v) => v,
                        Err(_) => {
                            /* HANDSHAKE STATE WRITE */

                            let _ = clone.handshakes.remove(&handshake_id);
                            return;
                        }
                    }
                }
            };

            let mut interval = interval(HANDSHAKE_RESEND_INTERVAL);

            let mtu = clone.policy.default_ip_mtu;
            let mut packet = Vec::with_capacity(mtu);

            varu32_write(&mut packet, SOCKET_ID_HANDSHAKE_REPLY);
            packet.extend_from_slice(&handshake_id.to_be_bytes());
            varusize_write(&mut packet, reply.len());

            // TODO: Deduplicate.
            tokio::select! {
                now = interval.tick() => {
                    let elapsed = now.duration_since(start_ts);
                    if elapsed >= HANDSHAKE_LIFETIME {
                        /* HANDSHAKE STATE WRITE */

                        // This handshake has expired so delete it.
                        let _ = clone.handshakes.remove(&handshake_id);
                    } else if elapsed <= HANDSHAKE_PAUSE_RESEND {
                        debug!(handshake_id, "sending fragmented handshake reply");
                        clone.send_message_fragments(mtu, &mut packet, &reply);
                    }
                }
                _ = (&mut state_rx) => {
                    /* HANDSHAKE STATE WRITE */

                    let _ = clone.handshakes.remove(&handshake_id);
                }
            }
        });
    }

    fn recv_init(&self, handshake_id: u128, uid: usize, full_message: &mut [u8]) {
        if full_message.len() <= AAD_LEN {
            warn!(
                handshake_id,
                length = full_message.len(),
                "received incorrect message length"
            );
            return;
        }

        let (suite, suite_no) = match self.entrance_algorithms.create_bob_suite(
            self.secret_key.to_alg(),
            None,
            full_message[ALICE_CIPHER_SUITE_RANGE].try_into().unwrap(),
        ) {
            Ok(v) => v,
            Err(error) => {
                warn!(handshake_id, ?error, "received invalid cipher suite");
                return;
            }
        };

        let (aad, message) = full_message.split_at_mut(AAD_LEN);

        match BobInit::process_initialize(suite, None, aad, message) {
            Ok(BobInit::Full(state)) => {
                let message_len = state.reply_len(suite_no.len());
                let mut message = vec![0; message_len].into_boxed_slice();
                let state = state.write_reply(&suite_no, &mut message);

                let (state_tx, state_rx) = oneshot::channel();
                let mut sending_tx_opt = None;

                /* HANDSHAKE STATE WRITE */

                self.handshakes.alter(&handshake_id, |_, handshake| {
                    if handshake.1 == uid {
                        if let HandshakeState::BobInit { sending_tx, .. } = handshake.0
                        {
                            sending_tx_opt = Some(sending_tx);
                            (HandshakeState::BobReply { state, desegmenter: OnceLock::new(), state_tx }, uid)
                        } else {
                            debug_assert!(false, "this should be unreachable since we must be in the BobInit state to process an init message");
                            (HandshakeState::Cooldown, uid)
                        }
                    } else {
                        handshake
                    }
                });

                if let Some(sending_tx) = sending_tx_opt {
                    let _ = sending_tx.send(BobSending { reply: message, state_rx });
                }
            }
            Ok(BobInit::Resume(state, payload_range, alices_public_key)) => {
                todo!()
            }
            Err(error) => {
                warn!(handshake_id, "received invalid handshake init");

                /* HANDSHAKE STATE WRITE */

                self.handshakes.alter(&handshake_id, |_, handshake| {
                    if handshake.1 == uid {
                        (HandshakeState::Cooldown, uid)
                    } else {
                        handshake
                    }
                });
            }
        };
    }

    fn recv_init_res(&self, handshake_id: u128, uid: usize, res: Result<Box<[u8]>, SegError>) {
        match res {
            Ok(mut full_message) => {
                self.recv_init(handshake_id, uid, &mut full_message);
            }
            Err(SegError::Segmented) => {
                trace!(handshake_id, "received incomplete init fragment");
            }
            Err(SegError::Invalid) => {
                warn!(handshake_id, "received invalid init fragment");
            }
            Err(SegError::Ignore) => {
                trace!(handshake_id, "ignored init fragment");
            }
        };
    }

    fn try_recv_init_seg(&self, packet: &mut [u8], idx: &mut usize, handshake_id: u128) -> bool {
        if let Some(entry) = self.handshakes.get(&handshake_id) {
            let (HandshakeState::BobInit { desegmenter: Some(desegmenter), .. }, uid) = entry.value() else {
                debug!(handshake_id, "ignored out of order init message fragment");
                return true;
            };
            let uid = *uid;

            let res = desegmenter.recv(packet, idx, true, true, true);
            drop(entry);
            self.recv_init_res(handshake_id, uid, res);
            return true;
        }
        false
    }

    fn recv_reply(
        &self,
        handshake_id: u128,
        uid: usize,
        local_payload: &[u8],
        state: AliceInit<CryptoSuite>,
        invite_code: InviteCode,
        message: &mut [u8],
    ) {
        match state.process_reply(message) {
            Ok(AliceReply::Full(mut state, payload_range)) => {
                // We allow bob's payload to be longer than 2 bytes in case a future update adds
                // more fields to it.
                if payload_range.start + 2 > payload_range.end {
                    warn!(handshake_id, "handshake reply is missing a cipher suite no");
                    return;
                }
                let suite_no = message[payload_range.start..payload_range.start + 2]
                    .try_into()
                    .unwrap();
                if let Err(error) = invite_code.algorithms.update_alice_suite(state.suite_mut(), suite_no) {
                    warn!(handshake_id, ?error, "handshake reply requests an invalid cipher suite");
                    return;
                }

                let message_len = state.confirm_len(local_payload.len());
                let mut message = vec![0; message_len].into_boxed_slice();
                let state = state.write_confirm(&self.secret_key, local_payload, &mut message);

                let (state_tx, state_rx) = oneshot::channel();
                let mut sending_tx_opt = None;

                /* HANDSHAKE STATE WRITE */

                self.handshakes.alter(&handshake_id, |_, handshake| {
                    if handshake.1 == uid {
                        if let HandshakeState::AliceInit { sending_tx, .. } = handshake.0
                        {
                            sending_tx_opt = Some(sending_tx);
                            (HandshakeState::AliceConfirm { invite_code, state, desegmenter: OnceLock::new(), state_tx }, uid)
                        } else {
                            debug_unreachable!("this should be unreachable since we must be in the AliceInit state to process a reply message");
                            (HandshakeState::Cooldown, uid)
                        }
                    } else {
                        handshake
                    }
                });

                if let Some(sending_tx) = sending_tx_opt {
                    let _ = sending_tx.send(AliceSending { confirm: message, state_rx });
                }
            }
            Ok(AliceReply::Resume(state, payload_range, alices_public_key)) => {
                todo!()
            }
            Err(error) => {
                warn!(handshake_id, ?error, "received invalid handshake reply");

                /* HANDSHAKE STATE WRITE */

                self.handshakes.alter(&handshake_id, |_, handshake| {
                    if handshake.1 == uid {
                        (HandshakeState::Cooldown, uid)
                    } else {
                        handshake
                    }
                });
            }
        };
    }

    fn recv_confirm(&self, handshake_id: u128, uid: usize, state: BobReply<CryptoSuite>, confirm: &mut [u8]) {
        let (state, payload_range, remote_public_key) = match state.process_confirm(confirm) {
            Ok(v) => v,
            Err(error) => {
                warn!(handshake_id, ?error, "received invalid handshake confirm");

                /* HANDSHAKE STATE WRITE */

                self.handshakes.alter(&handshake_id, |_, handshake| {
                    if handshake.1 == uid {
                        (HandshakeState::Cooldown, uid)
                    } else {
                        handshake
                    }
                });
                return;
            }
        };

        let remote_payload: AlicePayload = match from_slice(&confirm[payload_range]) {
            Ok(v) => v,
            Err(error) => {
                warn!(handshake_id, ?error, "failed to deserialize handshake confirm payload");
                return;
            }
        };

        let local_payload = match remote_payload {
            AlicePayload::JoinNetworkThroughEntrance { socket_id, netcode } => {
                if let Some(entrance) = self.entrance_nets.read().unwrap().get(&netcode) {
                    // let reserve_socket = self.

                    let payload = BobPayload::JoinNetworkThroughEntrance {
                        socket_id: todo!(),
                        host_key: entrance.host_key.as_bytes(),
                        admin_key: entrance.admin_key.as_ref().map(PublicKey::as_bytes),
                        raw_cert: (&entrance.self_cert).into(),
                    };
                    to_vec(Vec::new(), &payload).expect("todo")
                } else {
                    todo!();
                }
            }
        };

        let finalize_len = state.finalize_len(local_payload.len());
        let mut finalize = vec![0; finalize_len].into_boxed_slice();
        let (key, mut suite) = state.write_finalize(&self.secret_key, &local_payload, &mut finalize);

        /* HANDSHAKE STATE WRITE */

        self.handshakes.alter(&handshake_id, |_, handshake| {
            if handshake.1 == uid {
                if !matches!(handshake.0, HandshakeState::BobReply { .. }) {
                    debug_unreachable!(
                        "this should be unreachable since we must be in the BobReply state to process a reply message"
                    );
                }
                // TODO: This breaks the monitor.
                (HandshakeState::Cooldown, uid)
            } else {
                handshake
            }
        });

        let keys = key.derive(&mut suite);
        todo!()
    }

    fn recv_finalize(
        &self,
        handshake_id: u128,
        uid: usize,
        invite_code: InviteCode,
        state: AliceConfirm<CryptoSuite>,
        remote_message: &mut [u8],
    ) {
        let (key, mut suite, payload_range, mut remote_public_key) = match state.process_finalize(remote_message) {
            Ok(v) => v,
            Err(error) => {
                warn!(handshake_id, ?error, "received invalid handshake finalize");

                /* HANDSHAKE STATE WRITE */

                self.handshakes.alter(&handshake_id, |_, handshake| {
                    if handshake.1 == uid {
                        (HandshakeState::Cooldown, uid)
                    } else {
                        handshake
                    }
                });
                return;
            }
        };

        let remote_payload: BobPayload = match from_slice(&remote_message[payload_range]) {
            Ok(v) => v,
            Err(error) => {
                warn!(handshake_id, ?error, "failed to deserialize handshake confirm payload");
                return;
            }
        };

        match remote_payload {
            BobPayload::JoinNetworkThroughEntrance { socket_id, host_key, admin_key, raw_cert } => {
                let mut hasher = Sha3256::new(NETCODE);
                hasher.write(&invite_code.passcode);
                hasher.write(host_key);
                if !hasher.compare(&invite_code.netcode) {
                    warn!(handshake_id, "network entrance presented an inauthentic host key");
                    todo!("join error");
                    return;
                }

                let mut host_key = PublicKey::new(invite_code.algorithms, host_key);
                let cert = if let Some(admin_key) = admin_key {
                    let mut admin_key = PublicKey::new(invite_code.algorithms, admin_key);

                    raw_cert.authenticate_implicit(&suite, &mut host_key, &mut admin_key, &mut remote_public_key)
                } else {
                    raw_cert.authenticate_admin_implicit(&suite, &mut host_key, &mut remote_public_key)
                };

                let cert = cert else {
                    warn!(handshake_id, "could not authenticate network entrance");
                    todo!("join error");
                    return;
                };

                let keys = key.derive(&mut suite);
            }
        };
    }

    pub fn recv(&self, endpoint: Endpoint, packet: &mut [u8]) {
        let mut packet_idx = 0;
        let idx = &mut packet_idx;

        let Some(socket_id) = varu32_try_read(packet, idx) else {
            warn!("received invalid socket id");
            return;
        };

        if socket_id > SOCKET_ID_RESERVED_MAX {
            todo!()
        }

        if HANDSHAKE_ID_END > packet.len() {
            warn!("received invalid handshake id");
            return;
        }
        let handshake_id = u128::from_be_bytes(packet[HANDSHAKE_ID_RANGE].try_into().unwrap());
        *idx = HANDSHAKE_ID_END;

        match socket_id {
            SOCKET_ID_HANDSHAKE_INIT => {
                if self.try_recv_init_seg(packet, idx, handshake_id) {
                    return;
                }

                // We drop the write lock as soon as possible to reduce network-induced lock contention.
                match self.handshakes.entry(handshake_id) {
                    Entry::Occupied(entry) => {
                        drop(entry);

                        self.try_recv_init_seg(packet, idx, handshake_id);
                    }
                    Entry::Vacant(entry) => {
                        let (sending_tx, sending_rx) = oneshot::channel();

                        let mut header = [0u8; HANDSHAKE_HEADER_END];
                        header[HANDSHAKE_ID_RANGE].copy_from_slice(&handshake_id.to_be_bytes());

                        match Desegmenter::try_new_without_write(
                            packet,
                            *idx,
                            true,
                            true,
                            true,
                            (&header[..], MAX_HANDSHAKE_MESSAGE_LEN),
                        ) {
                            NewResult::Segmented(desegmenter) => {
                                let uid = self.handshake_count.fetch_add(1, Ordering::Relaxed);

                                /* HANDSHAKE STATE WRITE */

                                entry.insert((
                                    HandshakeState::BobInit { desegmenter: Some(desegmenter), sending_tx },
                                    uid,
                                ));

                                self.spawn_bob_handshake_monitor(handshake_id, sending_rx);

                                self.try_recv_init_seg(packet, idx, handshake_id);
                            }
                            NewResult::SingleSeg(range) => {
                                let uid = self.handshake_count.fetch_add(1, Ordering::Relaxed);

                                /* HANDSHAKE STATE WRITE */

                                entry.insert((HandshakeState::BobInit { desegmenter: None, sending_tx }, uid));

                                self.spawn_bob_handshake_monitor(handshake_id, sending_rx);

                                self.recv_init(handshake_id, uid, &mut packet[range]);
                            }
                            NewResult::AllocFailure => {
                                warn!(?handshake_id, "handshake init was ignored for being too large");
                            }
                            NewResult::Invalid => {
                                warn!(?handshake_id, "handshake init was ignored for being invalid");
                            }
                        }
                    }
                }
            }
            SOCKET_ID_HANDSHAKE_REPLY => {
                let Some(entry) = self.handshakes.get(&handshake_id) else {
                    trace!(handshake_id, "ignored out of order handshake reply fragment");
                    return;
                };

                let (HandshakeState::AliceInit { desegmenter, payload, state, invite_code, .. }, uid) = entry.value()
                else {
                    trace!(handshake_id, "ignored out of order handshake reply fragment");
                    return;
                };
                let uid = *uid;
                let invite_code = invite_code.clone();
                let payload = payload.clone();

                recv_segmented!(
                    "reply",
                    handshake_id,
                    packet,
                    idx,
                    entry,
                    desegmenter,
                    state,
                    |state, message| {
                        self.recv_reply(handshake_id, uid, &payload, state, invite_code, message);
                    }
                );
            }
            SOCKET_ID_HANDSHAKE_CONFIRM => {
                let Some(entry) = self.handshakes.get(&handshake_id) else {
                    trace!(handshake_id, "ignored out of order handshake confirm fragment");
                    return;
                };

                let (HandshakeState::BobReply { desegmenter, state, .. }, uid) = entry.value() else {
                    trace!(handshake_id, "ignored out of order handshake confirm fragment");
                    return;
                };
                let uid = *uid;

                recv_segmented!(
                    "confirm",
                    handshake_id,
                    packet,
                    idx,
                    entry,
                    desegmenter,
                    state,
                    |state, message| {
                        self.recv_confirm(handshake_id, uid, state, message);
                    }
                );
            }
            SOCKET_ID_HANDSHAKE_FINALIZE => {
                let Some(entry) = self.handshakes.get(&handshake_id) else {
                    trace!(handshake_id, "ignored out of order handshake finalize fragment");
                    return;
                };

                let (HandshakeState::AliceConfirm { desegmenter, invite_code, state, .. }, uid) = entry.value() else {
                    trace!(handshake_id, "ignored out of order handshake finalize fragment");
                    return;
                };
                let uid = *uid;
                let invite_code = invite_code.clone();

                recv_segmented!(
                    "finalize",
                    handshake_id,
                    packet,
                    idx,
                    entry,
                    desegmenter,
                    state,
                    |state, message| {
                        self.recv_finalize(handshake_id, uid, invite_code, state, message);
                    }
                );
            }
            _ => {
                warn!(socket_id, "received unrecognized socket id in reserved range");
            }
        }
    }

    pub async fn join(&self, invite_code: InviteCode) -> Result<(), JoinError> {
        for entrance_endpoint in invite_code.entrance_endpoints.iter() {
            // let socket_addr = match entrance_endpoint {
            //     Endpoint::UdpIpAddrPort40720(ip_addr) => SocketAddr::new(ip_addr, 40720),
            //     Endpoint::UdpSocketAddr(socket_addr) => socket_addr,
            // };

            // let _ = routes.try_push(Route::Udp(socket_addr));
        }

        let (suite, suite_no) = invite_code
            .algorithms
            .create_alice_suite(self.secret_key.to_alg(), None)?;

        // TODO: Move constants.
        let inner_message_len = AliceInit::initialize_len(&suite);
        let full_message_len = AAD_LEN + inner_message_len;

        let mut full_message = Vec::with_capacity(full_message_len);

        varu32_write(&mut full_message, SOCKET_ID_HANDSHAKE_INIT);

        let handshake_id: u128 = SecureRng.random();
        full_message.extend_from_slice(&handshake_id.to_be_bytes());

        full_message.extend_from_slice(&suite_no);

        full_message.resize(full_message_len, 0);

        let (aad, message) = full_message.split_at_mut(AAD_LEN);

        let state = AliceInit::initialize(suite, aad, message);

        let (send, mut recv) = oneshot::channel();

        let uid = self.handshake_count.fetch_add(1, Ordering::Relaxed);

        let socket = self.reserve_socket();

        let payload = to_vec(
            Vec::new(),
            &AlicePayload::JoinNetworkThroughEntrance { socket_id: socket.id(), netcode: invite_code.netcode },
        )
        .expect("todo");

        /* HANDSHAKE STATE WRITE */

        let _todo = self.handshakes.insert(
            handshake_id,
            (
                HandshakeState::AliceInit {
                    state,
                    invite_code: invite_code.clone(),
                    payload: payload.into(),
                    socket,
                    sending_tx: send,
                    desegmenter: OnceLock::new(),
                },
                uid,
            ),
        );

        let mut interval = interval(HANDSHAKE_RESEND_INTERVAL);
        let start_ts = Instant::now();

        let mut full_message = full_message.into_boxed_slice();
        let mut message = &full_message[PRE_MESSAGE_START..];

        let mtu = self.policy.default_ip_mtu;
        let mut packet = Vec::with_capacity(mtu);
        packet.extend_from_slice(&full_message[HANDSHAKE_HEADER_RANGE]);
        varusize_write(&mut packet, message.len());

        let mut state_rx;
        loop {
            tokio::select! {
                now = interval.tick() => {
                    let elapsed = now.duration_since(start_ts);
                    if elapsed >= HANDSHAKE_LIFETIME {
                        /* HANDSHAKE STATE WRITE */

                        // This handshake has expired so delete it.
                        let _ = self.handshakes.remove(&handshake_id);

                        return Err(todo!());
                    } else if elapsed <= HANDSHAKE_PAUSE_RESEND {
                        debug!(handshake_id, "sending fragmented handshake init");
                        self.send_message_fragments(mtu, &mut packet, message);
                    }
                }
                v = (&mut recv) => {
                    match v {
                        Ok(AliceSending { confirm, state_rx: rx }) => {
                            state_rx = rx;
                            full_message = confirm;
                            message = &full_message[..];
                            break;
                        }
                        Err(_) => {
                            /* HANDSHAKE STATE WRITE */

                            self.handshakes.remove(&handshake_id);

                            return Err(todo!());
                        }
                    }
                }
            }
        }

        loop {
            tokio::select! {
                now = interval.tick() => {
                    let elapsed = now.duration_since(start_ts);
                    if elapsed >= HANDSHAKE_LIFETIME {
                        /* HANDSHAKE STATE WRITE */

                        let _ = self.handshakes.remove(&handshake_id);

                        return Err(todo!());
                    } else if elapsed <= HANDSHAKE_PAUSE_RESEND {
                        debug!(handshake_id, "sending fragmented handshake confirm");
                        self.send_message_fragments(mtu, &mut packet, message);
                    }
                }
                v = (&mut state_rx) => {
                    match v {
                        Ok(_) => {
                            todo!()
                        }
                        Err(_) => {
                            /* HANDSHAKE STATE WRITE */

                            self.handshakes.remove(&handshake_id);

                            return Err(todo!());
                        }
                    }
                }
            }
        }
    }

    // pub fn leave(&self, net_id: NetId) {}
}
