
use std::{collections::VecDeque, sync::{Mutex, Weak}, task::{Poll, Waker}};

use arc_swap::ArcSwapAny;
use cbor4ii::serde::to_vec;
use dashmap::{DashMap, Entry};
use psqnet_transport::{
    HandshakeComplete, initiator::InitState, key_bundle::OfflineHash, responder::{InitOk, ReplyState},
};
use rand::RngExt;
use tracing::*;

use crate::core::{crypto::{SecretBundle, aes::HotAesGcmDecryptor, random::OpenSSLRand, transport::Crypto}, desegmenter::*, error::OpenError, protocol::*, runtime::{Runtime, TimestampUs, Work}, session::{SessionInner, UnacceptedReceiver, UnacceptedSender}, varint::*};

enum HandshakeEntry<R: Runtime> {
    InitSent {
        desegmenter: Option<Desegmenter<Box<[u8]>>>,
        route: R::Route,
        known_mtu: usize,
        waker: Waker,
        reserved_socket_id: SocketId,
        segments: Segmenter,
        state: InitState<Crypto, SecretBundle>,
    },
    InitRecv {
        desegmenter: Desegmenter<Box<[u8]>>,
        known_mtu: usize,
    },
    ReplySent {
        desegmenter: Option<Desegmenter<Box<[u8]>>>,
        known_mtu: usize,
        reserved_socket_id: SocketId,
        segments: Segmenter,
        state: ReplyState<Crypto>,
    },
    CompleteSent {
        segments: Segmenter,
        socket_id: SocketId,
    },
    CoolDown,
}

struct Socket<R: Runtime> {
    decryptor: HotAesGcmDecryptor,
    session: Weak<SessionInner<R>>,
}

pub struct Context<R: Runtime> {
    runtime: R,
    secret_key_bundle: ArcSwapAny<SecretBundle>,
    socket_table: DashMap<SocketId, Option<Socket<R>>>,
    handshake_table: DashMap<u128, (TimestampUs, HandshakeEntry<R>)>,
    handshake_resend_queue: Mutex<VecDeque<(TimestampUs, u128)>>,
    handshake_timeout_queue: Mutex<VecDeque<(TimestampUs, u128)>>,
}

impl<R: Runtime> Context<R> {
    pub fn new(runtime: R, secret_key_bundle: SecretBundle) -> Self {
        Self {
            runtime,
            secret_key_bundle: secret_key_bundle.into(),
            socket_table: DashMap::default(),
            handshake_table: DashMap::default(),
            handshake_resend_queue: Default::default(),
            handshake_timeout_queue: Default::default(),
        }
    }

    pub fn current_secret_key(&self) -> SecretBundle {
        self.secret_key_bundle.load_full()
    }

    pub fn replace_secret_key(&self, secret_key_bundle: SecretBundle) -> SecretBundle {
        self.secret_key_bundle.swap(secret_key_bundle)
    }

    pub async fn open(&self, remote_offline_hash: Option<OfflineHash>, route: R::Route) -> Result<UnacceptedSender<R>, OpenError> {
        let handshake_id = OpenSSLRand.random::<u128>() >> 8;
        debug_assert_eq!(SOCKET_ID_INIT_MESSAGE, 0);

        // let reply_id = handshake_id + HANDSHAKE_NO_SOCKET_ID_INC;

        let (payload, reserved_socket_id) = self.create_payload();

        let (message, state) = InitState::initialize(
            &handshake_id.to_be_bytes(),
            self.current_secret_key(),
            None,
            self.runtime.secs_since_unix_epoch(),
            payload,
            (),
        )
        .expect("infallible memory allocation failed");

        let known_mtu = self.runtime.get_conservative_mtu(&route);
        assert!(known_mtu >= MIN_MTU);

        struct HandshakeFuture<'a, R: Runtime> {
            ctx: &'a Context<R>,
            handshake_header: u128,
            known_mtu: usize,
            entry: Option<(R::Route, SocketId, Segmenter, InitState<Crypto, SecretBundle>)>
        }

        impl<'a, R: Runtime> Future for HandshakeFuture<'a, R> {
            type Output = Result<UnacceptedSender<R>, OpenError>;

            fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<Self::Output> {
                todo!();
                // if let Some((route, reserved_socket_id, segments, state)) = self.entry.take() {
                //     let now = self.ctx.runtime.now_microsec();

                //     self.ctx.handshake_table.insert(
                //         self.handshake_header & HANDSHAKE_ID_MASK,
                //         (now, HandshakeEntry::InitSent {
                //             desegmenter: None,
                //             route,
                //             known_mtu: self.known_mtu,
                //             waker: cx.waker().clone(),
                //             reserved_socket_id,
                //             segments,
                //             state,
                //         })
                //     );

                //     self.ctx.handshake_timeout_queue.lock().unwrap().push_back((now, self.handshake_header));
                //     self.ctx.handshake_resend_queue.lock().unwrap().push_back((now, self.handshake_header));

                //     todo!();
                //     Poll::Pending
                // } else {
                //     let mut ret = Poll::Pending;
                //     self.ctx.handshake_table.alter(&(self.handshake_header & HANDSHAKE_ID_MASK), |_, entry| {
                //         todo!();
                //     });
                //     ret
                // }
            }
        }

        HandshakeFuture {
            ctx: self,
            handshake_header: handshake_id | HANDSHAKE_ID_SOCKET_INIT,
            known_mtu,
            entry: Some((route, reserved_socket_id, Segmenter::new_handshake(message, handshake_id, known_mtu), state)),
        }.await
    }

    pub fn recv(&self, packet: &mut [u8], route: R::Route) -> Option<UnacceptedReceiver<R>> {
        let mut packet_idx = 0;
        let idx = &mut packet_idx;

        let Some(socket_id) = varu32_try_read(packet, idx) else {
            warn!("received invalid socket id");
            return None;
        };

        if socket_id > SOCKET_ID_RESERVED_MAX {
            // let Some(entry) = self.socket_table.get(&socket_id) else {
            //     info!(socket_id, "received unrecognized socket id");
            //     return None;
            // };
            // let Some(socket) = entry.value() else {
            //     info!(socket_id, "received unrecognized socket id");
            //     return None;
            // };
            // let Some(session) = socket.session.upgrade().map(Session) else {
            //     info!(socket_id, "received unrecognized socket id");
            //     return None;
            // };

            // let j = *idx + 4;
            // if j > packet.len() {
            //     warn!(socket_id, "received invalid counter");
            //     return None;
            // }
            // let counter = u32::from_be_bytes(packet[*idx..j].try_into().unwrap());
            // *idx = j;

            // // TODO: anti-replay
            // if !socket.decryptor.decrypt_in_place(counter, &mut packet[*idx..]) {
            //     info!(socket_id, "received corrupted or inauthentic packet");
            //     return None;
            // }

            // session.recv(packet, idx, route);
            return todo!();
        }

        if socket_id > SOCKET_ID_CONFIRM_MESSAGE {
            warn!(socket_id, "received unrecognized socket id in reserved range");
            return None;
        };
        if packet.len() <= HANDSHAKE_ID_LEN {
            warn!("received invalid handshake id");
            return None;
        };

        let handshake_id = u128::from_be_bytes(packet[..HANDSHAKE_ID_LEN].try_into().unwrap()) & HANDSHAKE_ID_MASK;
        *idx = HANDSHAKE_ID_LEN;

        match self.handshake_table.entry(handshake_id) {
            Entry::Vacant(entry) => {
                if socket_id != SOCKET_ID_INIT_MESSAGE {
                    // This case can happen with well behaved peers.
                    debug!(
                        handshake_id,
                        "received non-init handshake fragment on a new handshake"
                    );
                    return None;
                }
                // This is a new, segmented handshake. This is the only place a new handshake
                // is created for the responder.

                match Desegmenter::try_new(packet, idx, true, true, true, ()) {
                    NewResult::Segmented(desegmenter) => {
                        let now = self.runtime.now_microsec();

                        entry.insert((now, HandshakeEntry::InitRecv {
                            desegmenter,
                            known_mtu: self.runtime.get_conservative_mtu(&route).max(packet.len()),
                        }));
                        let mut queue = self.handshake_timeout_queue.lock().unwrap();
                        queue.push_back((now, handshake_id));
                        drop(queue);

                        None
                    }
                    NewResult::SingleSeg(message_range) => {
                        let now = self.runtime.now_microsec();

                        entry.insert((now, HandshakeEntry::CoolDown));
                        let mut queue = self.handshake_timeout_queue.lock().unwrap();
                        queue.push_back((now, handshake_id));
                        drop(queue);

                        let conservative_mtu = self.runtime.get_conservative_mtu(&route).max(packet.len());

                        self.recv_init_message(now, handshake_id, &mut packet[message_range], conservative_mtu)
                    }
                    NewResult::Invalid | NewResult::MissingLen => {
                        warn!(
                            handshake_id,
                            "received invalid segmentation data on a new handshake"
                        );
                        None
                    }
                    NewResult::AllocFailure => unreachable!("infallible allocation failed"),
                }
            }
            Entry::Occupied(mut entry) => {
                match (socket_id, &entry.get().1) {
                    (SOCKET_ID_REPLY_MESSAGE, HandshakeEntry::InitSent { .. }) => {
                        debug!(handshake_id, "received handshake reply fragment")
                    }
                    (SOCKET_ID_INIT_MESSAGE, HandshakeEntry::InitRecv { desegmenter, known_mtu }) => {
                        debug!(handshake_id, "received handshake init fragment")
                    }
                    (SOCKET_ID_CONFIRM_MESSAGE, HandshakeEntry::ReplySent { .. }) => {
                        debug!(handshake_id, "received handshake comfirm fragment")
                    }
                    _ => {
                        // This can occur naturally due to network reordering.
                        debug!(handshake_id, socket_id, "received unknown handshake fragment");
                        return None;
                    }
                }

                let mut _message_mem = None;
                let (ts, entry_mut) = entry.get_mut();
                let timestamp = *ts;

                let message = match entry_mut {
                    // This entry has an active desegmenter and is expecting this packet to
                    // contain more segments.
                    HandshakeEntry::InitRecv { desegmenter, known_mtu }
                    | HandshakeEntry::InitSent { desegmenter: Some(desegmenter), known_mtu, .. }
                    | HandshakeEntry::ReplySent { desegmenter: Some(desegmenter), known_mtu, .. } => {
                        *known_mtu = packet.len().max(*known_mtu);

                        match desegmenter.recv_mut(packet, idx, true, true, true) {
                            Ok(m) => _message_mem.insert(m),
                            Err(SegError::Segmented) => {
                                return None;
                            }
                            Err(SegError::Invalid) => {
                                warn!("received invalid segmentation data");
                                return None;
                            }
                        }
                    }
                    // This entry is waiting for a response to a previously sent handshake
                    // packet.
                    HandshakeEntry::InitSent { desegmenter, known_mtu, .. }
                    | HandshakeEntry::ReplySent { desegmenter, known_mtu, .. } => {
                        debug_assert!(desegmenter.is_none());
                        *known_mtu = packet.len().max(*known_mtu);

                        match Desegmenter::try_new(packet, idx, true, true, true, ()) {
                            NewResult::Segmented(d) => {
                                trace!(handshake_id, "received handshake fragment");
                                *desegmenter = Some(d);
                                return None;
                            }
                            NewResult::SingleSeg(message_range) => &mut packet[message_range],
                            NewResult::Invalid | NewResult::MissingLen => {
                                warn!(handshake_id, "received invalid segmentation data");
                                return None;
                            }
                            NewResult::AllocFailure => unreachable!(),
                        }
                    }
                    _ => unreachable!(),
                };

                // Drop the lock so the handshake can be processed outside of the critical
                // section.
                let pre_entry = std::mem::replace(entry_mut, HandshakeEntry::CoolDown);
                drop(entry);

                match pre_entry {
                    HandshakeEntry::InitRecv { known_mtu, .. } => {
                        self.recv_init_message(timestamp, handshake_id, message, known_mtu)
                    }
                    HandshakeEntry::InitSent { known_mtu, state, reserved_socket_id, .. } => {
                        match state.process_reply(message, self.runtime.secs_since_unix_epoch(), (), ()) {
                            Ok(complete) => {
                                todo!()
                                // self.handshake_complete(handshake_id | HANDSHAKE_ID_SOCKET_CONFIRM, known_mtu, reserved_socket_id, complete)
                            }
                            Err(error) => {
                                warn!(handshake_id, error = ?error, "could not authenticate handshake reply");
                                let _e = self.socket_table.remove(&reserved_socket_id);
                                debug_assert!(matches!(_e, Some((_, None))));

                                None
                            }
                        }
                    }
                    HandshakeEntry::ReplySent { known_mtu, reserved_socket_id, state, .. } => {
                        match state.process_confirm(message, self.runtime.secs_since_unix_epoch(), ()) {
                            Ok(complete) => {
                                debug_assert!(complete.message_to_send.is_none());
                                todo!();
                                // self.handshake_complete(0, 0, reserved_socket_id, complete)
                            }
                            Err(error) => {
                                warn!(handshake_id, error = ?error, "could not authenticate handshake confirmation");
                                let _e = self.socket_table.remove(&reserved_socket_id);
                                debug_assert!(matches!(_e, Some((_, None))));

                                None
                            }
                        }
                    }
                    _ => unreachable!(),
                }
            }
        }
    }

    pub async fn submit_work(&self, work: Work) {

    }

    pub fn close_all(&self) {

    }

    fn create_payload(&self) -> (Vec<u8>, SocketId) {
        let mut i = 0;
        loop {
            i += 1;
            let new_socket_id = if i <= 2 {
                rand::random_range(SOCKET_ID_RESERVED_MAX + 1..VARINT_U16_MAX as SocketId)
            } else {
                rand::random_range(SOCKET_ID_RESERVED_MAX + 1..VARINT_U32_MAX)
            };

            if !self.socket_table.contains_key(&new_socket_id) {
                // Without this match there would be a race condition from chance `socket_id` collisions.
                match self.socket_table.entry(new_socket_id) {
                    Entry::Occupied(_) => {
                        continue;
                    }
                    Entry::Vacant(entry) => {
                        entry.insert(None);
                    }
                }

                return (
                    to_vec(
                        Vec::new(),
                        &HandshakePayload {
                            major_version: CUR_MAJOR_VERSION,
                            minor_version: CUR_MINOR_VERSION,
                            socket_id: new_socket_id,
                        },
                    )
                    .expect("memory limit error"),
                    new_socket_id,
                );
            }
        }
    }

    fn recv_init_message(&self, issued_at: TimestampUs, handshake_id: u128, message: &mut [u8], mtu: usize) -> Option<UnacceptedReceiver<R>> {
        trace!(handshake_id, "recv initial message");
        // If `reserved_socket_id` is `Some` then it is a key in `socket_table`
        // and needs to eventually be removed from it.
        let mut reserved_socket_id = None;
        let create_payload = || {
            let (p, s) = self.create_payload();
            reserved_socket_id = Some(s);
            p
        };

        match ReplyState::process_initialize(
            &handshake_id.to_be_bytes(),
            message,
            &self.current_secret_key(),
            None,
            self.runtime.secs_since_unix_epoch(),
            (),
            create_payload,
        ) {
            Ok(InitOk::Complete(complete)) => {
                let reserved_socket_id = reserved_socket_id.expect("reserved socket id was absent");

                todo!();
                // self.handshake_complete(handshake_id | HANDSHAKE_ID_SOCKET_REPLY, mtu, reserved_socket_id, complete)
            }
            Ok(InitOk::Incomplete(reply_message, state)) => {
                let reserved_socket_id = reserved_socket_id.expect("reserved socket id was absent");

                let segments = Segmenter::new_handshake(reply_message, handshake_id | HANDSHAKE_ID_SOCKET_REPLY, mtu);

                let new_entry = HandshakeEntry::ReplySent { desegmenter: None, known_mtu: mtu, reserved_socket_id, segments, state };

                if let Entry::Occupied(mut entry) = self.handshake_table.entry(handshake_id) {
                    let (cur_issued_at, entry_mut) = entry.get_mut();

                    if issued_at == *cur_issued_at && let HandshakeEntry::CoolDown = entry_mut {
                        *entry_mut = new_entry;

                        return None;
                    }
                }

                info!(handshake_id, "handshake timed out before reply could be sent");

                None
            }
            Err(error) => {
                if let Some(socket_id) = reserved_socket_id {
                    let _e = self.socket_table.remove(&socket_id);
                    debug_assert!(matches!(_e, Some((_, None))));
                }

                todo!();
            }
        }
    }

    fn handshake_complete(&self, issued_at: TimestampUs, header: u128, mtu: usize, new_socket_id: SocketId, complete: HandshakeComplete<Crypto>) -> Option<UnacceptedReceiver<R>> {
        todo!()
        // let new_entry = if let Some(message) = complete.message_to_send {
        //     let segments = Segmenter::new_handshake(message, header, mtu);
        //     HandshakeEntry::CompleteSent { segments, socket_id: new_socket_id }
        // } else {
        //     HandshakeEntry::CoolDown
        // };

        // if let Entry::Occupied(mut entry) = self.handshake_table.entry(header & HANDSHAKE_ID_MASK) {
        //     let (cur_issued_at, entry_mut) = entry.get_mut();

        //     if issued_at == *cur_issued_at && let HandshakeEntry::Reseverved = entry_mut {
        //         *entry_mut = new_entry;


        //         let decryptor = HotAesGcmDecryptor::new(complete.keys.recv_key());

        //         self.socket_table.insert(new_socket_id, Some(Socket {
        //             decryptor,
        //             session: todo!(),
        //         }));
        //         todo!()
        //     }
        // }

        // return None;
    }
}
