use std::{
    collections::HashMap, net::SocketAddr, ops::{Deref, DerefMut}, sync::{Arc, OnceLock}, time::Duration,
};

use arrayvec::ArrayVec;
use cbor4ii::serde::to_vec;
use dashmap::{DashMap, Entry};
use psqnet_transport::{AliceConfirm, AliceInit, BobInit, BobReply, initialize_len};
use rand::RngExt;
use tokio::{
    net::UdpSocket,
    spawn,
    sync::oneshot,
    time::{Instant, interval},
};
use tracing::{debug, trace, warn};

use crate::{
    address::ExternalEndpoint, crypto::{
        AlgError, AllowedAlgorithms, DeviceId, InviteCode, NetId, PublicKey, SecureRng, SupportedKem, SupportedSecretKey,
    }, desegmenter::{Desegmenter, NewResult, SegError, WORD_LEN}, device_policy::*, peer::{Peer, Route, Routes}, protocol::*, varint::*,
};

#[derive(Clone)]
pub struct Device(Arc<DeviceInner>);

impl Deref for Device {
    type Target = DeviceInner;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

struct DeviceInner {
    pub(crate) secret_key: SupportedSecretKey,
    pub(crate) peers: HashMap<DeviceId, Arc<Peer>>,
    pub(crate) handshakes: DashMap<u128, HandshakeState>,
    pub(crate) sockets: HashMap<SocketId, (Arc<Peer>, u32)>,
    pub(crate) policy: DevicePolicy,
    pub(crate) udp_socket: UdpSocket,
    pub(crate) entrance_algorithms: AllowedAlgorithms,
}

struct PrefixBox(Box<[u8]>, usize);

impl Deref for PrefixBox {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0[self.1..]
    }
}

impl DerefMut for PrefixBox {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0[self.1..]
    }
}

struct BobSending {
    reply: Box<[u8]>,
    // routes
    state_rx: oneshot::Receiver<()>,
}

enum HandshakeState {
    Cooldown,
    AliceInit {
        desegmenter: OnceLock<Desegmenter<PrefixBox>>,
        state: AliceInit<SupportedKem, PublicKey>,
        ret_channel: oneshot::Sender<()>,
    },
    AliceConfirm {
        desegmenter: OnceLock<Desegmenter<PrefixBox>>,
        state: AliceConfirm,
        ret_channel: oneshot::Sender<()>,
    },
    BobInitSingleSeg {
        sending_tx: oneshot::Sender<BobSending>,
    },
    BobInit {
        desegmenter: Desegmenter<PrefixBox>,
        sending_tx: oneshot::Sender<BobSending>,
    },
    BobReply {
        desegmenter: OnceLock<Desegmenter<PrefixBox>>,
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
    pub fn new() -> Self {
        todo!()
    }

    async fn spawn_bob_handshake_monitor(&self, handshake_id: u128, sending_rx: oneshot::Receiver<BobSending>) {
        let clone = self.clone();
        spawn(async move {
            todo!()
        });
    }

    fn recv_init(&self, handshake_id: u128, full_message: &mut [u8]) {
        if full_message.len() <= AAD_LEN {
            warn!(handshake_id, length = full_message.len(), "received incorrect message length");
            return
        }

        let (mut sym, mut kem, crypto_len, suite) = match self.entrance_algorithms.bob_handshake(&self.secret_key, full_message[CIPHER_SUITE_RANGE].try_into().unwrap(), None) {
            Ok(v) => v,
            Err(error) => {
                warn!(handshake_id, "received invalid cipher suite");
                return
            }
        };

        let (aad, message) = full_message.split_at_mut(AAD_LEN);

        match BobInit::<SupportedKem, PublicKey>::process_initialize(
            &mut sym,
            &mut kem,
            crypto_len,
            None,
            aad,
            message,
        ) {
            Ok(BobInit::Full(state)) => {
                let payload = match to_vec(Vec::new(), &BobInsecurePayload {
                suite,
                }) {
                    Ok(p) => p,
                    Err(error) => {
                        tracing::error!(?handshake_id, ?error, "unexpected error encountered when writing bob's payload");
                        return;
                    }
                };
                let len = state.reply_len(payload.len());
                let mut reply = vec![0; len].into_boxed_slice();
                let state = state.write_reply(&mut sym, &payload, &mut reply);

                let (state_tx, state_rx) = oneshot::channel();
                let mut sending_tx_opt = None;

                self.handshakes.alter(&handshake_id, |_, handshake| {
                    if let HandshakeState::BobInit { sending_tx, .. } | HandshakeState::BobInitSingleSeg { sending_tx } = handshake {
                        sending_tx_opt = Some(sending_tx);
                        HandshakeState::BobReply { state, desegmenter: OnceLock::new(), state_tx }
                    } else {
                        HandshakeState::Cooldown
                    }
                });

                if let Some(sending_tx) = sending_tx_opt {
                    let _ = sending_tx.send(BobSending {
                        reply,
                        state_rx,
                    });
                }
            }
            Ok(BobInit::Resume(state, payload_range, alices_public_key)) => {
                todo!()
            }
            Err(error) => {
                warn!(handshake_id, "received invalid init message");
                self.handshakes.alter(&handshake_id, |_, _| {
                    HandshakeState::Cooldown
                });
            }
        };
    }

    fn recv_init_res(&self, handshake_id: u128, res: Result<PrefixBox, SegError>) {
        let mut full_message = match res {
            Ok(m) => m.0,
            Err(segmentation) => {
                trace!("received init message fragment");
                return
            }
        };
        self.recv_init(handshake_id, &mut full_message);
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
                if let Some(entry) = self.handshakes.get(&handshake_id) {
                    if let HandshakeState::BobInit { desegmenter, .. } = entry.value() {
                        let res = desegmenter.recv(packet, idx, true, true, true);
                        drop(entry);
                        self.recv_init_res(handshake_id, res);
                    } else {
                        debug!(handshake_id, "received out of order init message fragment");
                    }
                } else {
                    match self.handshakes.entry(handshake_id) {
                        Entry::Occupied(mut entry) => {
                            if let HandshakeState::BobInit { desegmenter, .. } = entry.get_mut() {
                                let res = desegmenter.recv_mut(packet, idx, true, true, true);
                                drop(entry);
                                self.recv_init_res(handshake_id, res);
                            } else {
                                debug!(handshake_id, "received out of order init message fragment");
                            };
                        }
                        Entry::Vacant(entry) => {
                            let (sending_tx, sending_rx) = oneshot::channel();
                            let alloc = |len| {
                                let full_len = len + HANDSHAKE_HEADER_END;
                                if full_len >= MAX_HANDSHAKE_MESSAGE_LEN {
                                    return None;
                                }
                                let mut mem = vec![0; full_len].into_boxed_slice();
                                mem[HANDSHAKE_ID_RANGE].copy_from_slice(&handshake_id.to_be_bytes());
                                Some(PrefixBox(mem, HANDSHAKE_HEADER_END))
                            };
                            match Desegmenter::try_new(packet, idx, true, true, true, alloc) {
                                NewResult::Segmented(desegmenter) => {
                                    entry.insert(HandshakeState::BobInit { desegmenter, sending_tx });

                                    self.spawn_bob_handshake_monitor(handshake_id, sending_rx);
                                }
                                NewResult::SingleSeg(range) => {
                                    entry.insert(HandshakeState::BobInitSingleSeg { sending_tx });

                                    self.spawn_bob_handshake_monitor(handshake_id, sending_rx);

                                    self.recv_init(handshake_id, &mut packet[range]);
                                }
                                NewResult::AllocFailure => {
                                    warn!(?handshake_id, "handshake init message was ignored for being too large")
                                }
                                NewResult::Invalid => {
                                    warn!(?handshake_id, "handshake init message was ignored for being invalid")
                                }
                            }
                        }
                    }
                }
            }
            SOCKET_ID_HANDSHAKE_REPLY => {}
            SOCKET_ID_HANDSHAKE_CONFIRM => {}
            SOCKET_ID_HANDSHAKE_FINALIZE => {}
            _ => {
                warn!(socket_id, "received unrecognized socket id in reserved range");
            }
        }
    }

    pub async fn join(&self, invite_code: InviteCode) -> Result<(), JoinError> {
        let mut routes = ArrayVec::new();

        for entrance_endpoint in invite_code.entrance_endpoints {
            let socket_addr = match entrance_endpoint {
                ExternalEndpoint::UdpIpAddrPort40720(ip_addr) => SocketAddr::new(ip_addr, 40720),
                ExternalEndpoint::UdpSocketAddr(socket_addr) => socket_addr,
            };

            let _ = routes.try_push(Route::Udp(socket_addr));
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

        let _todo = self.handshakes.insert(
            handshake_id,
            Handshake { routes, desegmenter: OnceLock::new(), state: HandshakeState::AliceInit { state, ret_channel: send } },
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
                        // This handshake has expired so delete it.
                        self.handshakes.remove(&handshake_id);
                        return Err(todo!());
                    } else if elapsed <= HANDSHAKE_PAUSE_RESEND {
                        // We assume a packet was lost and we resend the entire message.
                        let mut i = 0;
                        loop {
                            let start = i * WORD_LEN;
                            packet.resize(HANDSHAKE_HEADER_END, 0);
                            varusize_write(&mut packet, message.len());
                            varusize_write(&mut packet, i);
                            let plpmtw = (mtu - packet.len()) / WORD_LEN;
                            let end = start + plpmtw * WORD_LEN;
                            if end < message.len() {
                                packet.extend_from_slice(&message[start..end]);
                                // for route in routes {
                                //     route
                                // }
                                todo!("send");
                                i += plpmtw;
                            } else {
                                packet.extend_from_slice(&message[start..]);
                                todo!("send");
                                break;
                            }
                        }
                    }
                }
                v = (&mut recv) => {
                    return v.map_err(|_| todo!());
                }
            }
        }
    }

    pub fn leave(&self, net_id: NetId) {}
}
