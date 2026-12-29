use std::{
    collections::HashMap,
    net::SocketAddr,
    ops::{Deref, DerefMut},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};

use cbor4ii::serde::to_vec;
use dashmap::{DashMap, Entry};
use psqnet_transport::{AliceConfirm, AliceInit, AliceReply, BobInit, BobReply, initialize_len};
use rand::RngExt;
use tokio::{
    net::UdpSocket,
    spawn,
    sync::oneshot,
    time::{Instant, interval, sleep_until},
};
use tracing::{debug, trace, warn};

use crate::{
    address::ExternalEndpoint,
    crypto::{
        AlgError, AllowedAlgorithms, DeviceId, InviteCode, NetId, PublicKey, SecureRng, SupportedKem,
        SupportedSecretKey,
    },
    desegmenter::{Desegmenter, NewResult, PrefixMem, SegError, WORD_LEN},
    device_policy::*,
    peer::{Peer, Route, Routes},
    protocol::*,
    varint::*,
};

#[derive(Clone)]
pub struct Device(Arc<DeviceInner>);

impl Deref for Device {
    type Target = DeviceInner;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

pub struct DeviceInner {
    pub(crate) secret_key: SupportedSecretKey,
    pub(crate) peers: HashMap<DeviceId, Arc<Peer>>,
    pub(crate) handshakes: DashMap<u128, (HandshakeState, usize)>,
    pub(crate) handshake_count: AtomicUsize,
    pub(crate) sockets: HashMap<SocketId, (Arc<Peer>, u32)>,
    pub(crate) policy: DevicePolicy,
    pub(crate) udp_socket: UdpSocket,
    pub(crate) entrance_algorithms: AllowedAlgorithms,
}

struct BobSending {
    message: Box<[u8]>,
    // routes
    state_rx: oneshot::Receiver<()>,
}

enum HandshakeState {
    Cooldown,
    AliceInit {
        desegmenter: OnceLock<Option<Desegmenter<PrefixMem>>>,
        state: AliceInit<SupportedKem, PublicKey>,
        ret_channel: oneshot::Sender<()>,
    },
    AliceConfirm {
        desegmenter: OnceLock<Desegmenter<PrefixMem>>,
        state: AliceConfirm,
        ret_channel: oneshot::Sender<()>,
    },
    BobInitSingleSeg {
        sending_tx: oneshot::Sender<BobSending>,
    },
    BobInit {
        desegmenter: Desegmenter<PrefixMem>,
        sending_tx: oneshot::Sender<BobSending>,
    },
    BobReply {
        desegmenter: OnceLock<Desegmenter<PrefixMem>>,
        state: BobReply,
        state_tx: oneshot::Sender<()>,
    },
}

pub enum JoinError {
    TODO,
}

impl From<AlgError> for JoinError {
    fn from(value: AlgError) -> Self {
        todo!()
    }
}

impl Device {
    fn spawn_bob_handshake_monitor(&self, handshake_id: u128, mut sending_rx: oneshot::Receiver<BobSending>) {
        let start_ts = Instant::now();
        let clone = self.clone();
        spawn(async move {
            let expiry = start_ts + HANDSHAKE_LIFETIME;
            let sleep = sleep_until(expiry);
            let BobSending { message, mut state_rx } = tokio::select! {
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

            varusize_write(&mut packet, SOCKET_ID_HANDSHAKE_REPLY);
            packet.extend_from_slice(&handshake_id.to_be_bytes());
            varusize_write(&mut packet, message.len());
            let header_len = packet.len();

            // TODO: Deduplicate
            tokio::select! {
                now = interval.tick() => {
                    let elapsed = now.duration_since(start_ts);
                    if elapsed >= HANDSHAKE_LIFETIME {
                        /* HANDSHAKE STATE WRITE HERE */

                        // This handshake has expired so delete it.
                        let _ = clone.handshakes.remove(&handshake_id);
                    } else if elapsed <= HANDSHAKE_PAUSE_RESEND {
                        // We assume a packet was lost and we resend the entire message.
                        let mut i = 0;
                        while i * WORD_LEN < message.len() {
                            // TODO: Add the option to pad every packet to a full mtu.
                            let start = i * WORD_LEN;
                            packet.resize(header_len, 0);
                            varusize_write(&mut packet, i);
                            let plpmtw = (mtu - packet.len()) / WORD_LEN;
                            let end = start + plpmtw * WORD_LEN;

                            packet.extend_from_slice(&message[start..end.min(message.len())]);

                            todo!("send");

                            i += plpmtw;
                        }
                    }
                }
                _ = (&mut state_rx) => {
                    /* HANDSHAKE STATE WRITE HERE */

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

        let (mut sym, mut kem, crypto_len, suite) = match self.entrance_algorithms.bob_handshake(
            &self.secret_key,
            full_message[CIPHER_SUITE_RANGE].try_into().unwrap(),
            None,
        ) {
            Ok(v) => v,
            Err(error) => {
                warn!(handshake_id, "received invalid cipher suite");
                return;
            }
        };

        let (aad, message) = full_message.split_at_mut(AAD_LEN);

        match BobInit::<SupportedKem, PublicKey>::process_initialize(&mut sym, &mut kem, crypto_len, None, aad, message)
        {
            Ok(BobInit::Full(state)) => {
                let payload = match to_vec(Vec::new(), &BobInsecurePayload { suite }) {
                    Ok(p) => p,
                    Err(error) => {
                        tracing::error!(
                            ?handshake_id,
                            ?error,
                            "unexpected error encountered when writing bob's payload"
                        );
                        return;
                    }
                };
                let len = state.reply_len(payload.len());
                let mut reply = vec![0; len].into_boxed_slice();
                let state = state.write_reply(&mut sym, &payload, &mut reply);

                let (state_tx, state_rx) = oneshot::channel();
                let mut sending_tx_opt = None;

                /* HANDSHAKE STATE WRITE HERE */

                self.handshakes.alter(&handshake_id, |_, handshake| {
                    if handshake.1 == uid {
                        if let HandshakeState::BobInit { sending_tx, .. }
                        | HandshakeState::BobInitSingleSeg { sending_tx } = handshake.0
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
                    let _ = sending_tx.send(BobSending { message: reply, state_rx });
                }
            }
            Ok(BobInit::Resume(state, payload_range, alices_public_key)) => {
                todo!()
            }
            Err(error) => {
                warn!(handshake_id, "received invalid handshake init");

                /* HANDSHAKE STATE WRITE HERE */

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
            Err(segmentation) => {
                trace!("received init message fragment");
            }
        };
    }

    fn try_recv_init_seg(&self, packet: &mut [u8], idx: &mut usize, handshake_id: u128) -> bool {
        if let Some(entry) = self.handshakes.get(&handshake_id) {
            let (HandshakeState::BobInit { desegmenter, .. }, uid) = entry.value() else {
                debug!(handshake_id, "received out of order init message fragment");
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
        state: AliceInit<SupportedKem, PublicKey>,
        message: &mut [u8],
    ) {
        match state.process_reply(&mut sym, kem, message) {
            Ok(AliceReply::Full(state, payload_range)) => {
                let payload = match to_vec(Vec::new(), &BobInsecurePayload { suite }) {
                    Ok(p) => p,
                    Err(error) => {
                        tracing::error!(
                            ?handshake_id,
                            ?error,
                            "unexpected error encountered when writing bob's payload"
                        );
                        return;
                    }
                };
                let len = state.reply_len(payload.len());
                let mut reply = vec![0; len].into_boxed_slice();
                let state = state.write_reply(&mut sym, &payload, &mut reply);

                let (state_tx, state_rx) = oneshot::channel();
                let mut sending_tx_opt = None;

                /* HANDSHAKE STATE WRITE HERE */

                self.handshakes.alter(&handshake_id, |_, handshake| {
                    if handshake.1 == uid {
                        if let HandshakeState::BobInit { sending_tx, .. }
                        | HandshakeState::BobInitSingleSeg { sending_tx } = handshake.0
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
                    let _ = sending_tx.send(BobSending { message: reply, state_rx });
                }
            }
            Ok(AliceReply::Resume(state, payload_range, alices_public_key)) => {
                todo!()
            }
            Err(error) => {
                warn!(handshake_id, "received invalid handshake init");

                /* HANDSHAKE STATE WRITE HERE */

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

    fn recv(&self, endpoint: ExternalEndpoint, packet: &mut [u8]) {
        let mut packet_idx = 0;
        let idx = &mut packet_idx;

        let Some(socket_id) = varusize_try_read(packet, idx) else {
            warn!("received invalid socket id");
            return;
        };

        if socket_id > VARINT_U8_MAX as usize {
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

                                entry.insert((HandshakeState::BobInit { desegmenter, sending_tx }, uid));

                                self.spawn_bob_handshake_monitor(handshake_id, sending_rx);

                                self.try_recv_init_seg(packet, idx, handshake_id);
                            }
                            NewResult::SingleSeg(range) => {
                                let uid = self.handshake_count.fetch_add(1, Ordering::Relaxed);

                                /* HANDSHAKE STATE WRITE */

                                entry.insert((HandshakeState::BobInitSingleSeg { sending_tx }, uid));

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
                if let Some(entry) = self.handshakes.get(&handshake_id) {
                    let (HandshakeState::AliceInit { desegmenter, state, .. }, uid) = entry.value() else {
                        debug!(handshake_id, "received out of order handshake init fragment");
                        return;
                    };
                    let uid = *uid;

                    let mut single_seg = None;
                    let mut was_init = false;
                    let desegmenter = desegmenter.get_or_init(|| {
                        was_init = true;

                        let prefix: &[u8] = &[];
                        let res = Desegmenter::try_new_without_write(
                            packet,
                            *idx,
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
                                warn!(?handshake_id, "handshake reply was ignored for being too large");
                                None
                            }
                            NewResult::Invalid => {
                                warn!(?handshake_id, "handshake reply was ignored for being invalid");
                                None
                            }
                        }
                    });

                    if let Some(desegmenter) = desegmenter {
                        let res = desegmenter.recv(packet, idx, true, true, true);
                        let state = state.clone();
                        drop(entry);

                        match res {
                            Ok(mut message) => {
                                self.recv_reply(handshake_id, uid, state, &mut message);
                            }
                            Err(error) => {
                                todo!();
                            }
                        }
                    } else if let Some(range) = single_seg {
                        drop(entry);

                        self.recv_reply(handshake_id, uid, &mut packet[range]);
                    } else if !was_init {
                        debug!(?handshake_id, "unexpected handshake reply fragment was ignored")
                    }
                }
            }
            SOCKET_ID_HANDSHAKE_CONFIRM => {}
            SOCKET_ID_HANDSHAKE_FINALIZE => {}
            _ => {
                warn!(socket_id, "received unrecognized socket id in reserved range");
            }
        }
    }

    pub async fn join(&self, invite_code: InviteCode) -> Result<(), JoinError> {
        for entrance_endpoint in invite_code.entrance_endpoints {
            let socket_addr = match entrance_endpoint {
                ExternalEndpoint::UdpIpAddrPort40720(ip_addr) => SocketAddr::new(ip_addr, 40720),
                ExternalEndpoint::UdpSocketAddr(socket_addr) => socket_addr,
            };

            // let _ = routes.try_push(Route::Udp(socket_addr));
        }

        let (mut sym, mut kem, crypto_len, suite) = invite_code.algorithms.alice_handshake(&self.secret_key)?;

        // TODO: Move constants.
        let inner_message_len = initialize_len(crypto_len);
        let full_message_len = AAD_LEN + inner_message_len;

        let mut full_message = Vec::with_capacity(full_message_len);

        varu8_write(&mut full_message, 0);

        let handshake_id: u128 = SecureRng.random();
        full_message.extend_from_slice(&handshake_id.to_be_bytes());

        full_message.extend_from_slice(&suite.to_bytes());

        full_message.resize(full_message_len, 0);

        let (aad, message) = full_message.split_at_mut(AAD_LEN);

        let state = AliceInit::initialize(&mut sym, &mut kem, crypto_len, aad, message);

        let (send, mut recv) = oneshot::channel();

        let uid = self.handshake_count.fetch_add(1, Ordering::Relaxed);

        /* HANDSHAKE STATE WRITE */

        let _todo = self.handshakes.insert(
            handshake_id,
            (
                HandshakeState::AliceInit { state, ret_channel: send, desegmenter: OnceLock::new() },
                uid,
            ),
        );

        let mut interval = interval(HANDSHAKE_RESEND_INTERVAL);
        let start_ts = Instant::now();

        let mtu = self.policy.default_ip_mtu;
        let mut packet = Vec::with_capacity(mtu);
        packet.extend_from_slice(&full_message[HANDSHAKE_HEADER_RANGE]);
        let message = &full_message[PRE_MESSAGE_START..];

        loop {
            tokio::select! {
                now = interval.tick() => {
                    let elapsed = now.duration_since(start_ts);
                    if elapsed >= HANDSHAKE_LIFETIME {
                        /* HANDSHAKE STATE WRITE */

                        // This handshake has expired so delete it.
                        self.handshakes.remove(&handshake_id);

                        return Err(todo!());
                    } else if elapsed <= HANDSHAKE_PAUSE_RESEND {
                        // We assume a packet was lost and we resend the entire message.
                        let mut i = 0;
                        while i * WORD_LEN < message.len() {
                            // TODO: Add the option to pad every packet to a full mtu.
                            let start = i * WORD_LEN;
                            packet.resize(HANDSHAKE_HEADER_END, 0);
                            varusize_write(&mut packet, message.len());
                            varusize_write(&mut packet, i);
                            let plpmtw = (mtu - packet.len()) / WORD_LEN;
                            let end = start + plpmtw * WORD_LEN;

                            packet.extend_from_slice(&message[start..end.min(message.len())]);

                            todo!("send");

                            i += plpmtw;
                        }
                    }
                }
                v = (&mut recv) => {
                    /* HANDSHAKE STATE WRITE */

                    self.handshakes.remove(&handshake_id);

                    return v.map_err(|_| todo!());
                }
            }
        }
    }

    pub fn leave(&self, net_id: NetId) {}
}
