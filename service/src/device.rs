use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use dashmap::DashMap;
use psqnet_transport::{AliceInit, initialize_len};
use rand::RngExt;
use tokio::{net::UdpSocket, spawn, sync::oneshot, task, time::interval};
use tracing::warn;

use crate::{
    address::ExternalEndpoint,
    crypto::{AlgorithmError, DeviceId, InviteCode, NetId, PublicKey, SecureRng, SupportedKem, SupportedSecretKey},
    desegmenter::{Desegmenter, Segmenter},
    device_policy::DevicePolicy,
    peer::{Peer, PeerState, Route, Routes},
    protocol::*,
    varint::*,
};

pub struct Device {
    pub(crate) secret_key: SupportedSecretKey,
    pub(crate) peers: HashMap<DeviceId, Arc<Peer>>,
    pub(crate) handshakes: DashMap<u128, HandshakeState>,
    pub(crate) sockets: HashMap<u32, Arc<Peer>>,
    pub(crate) policy: DevicePolicy,
    pub(crate) udp_socket: UdpSocket,
}

pub enum HandshakeState {
    AliceInit {
        state: AliceInit<SupportedKem, PublicKey>,
        routes: Routes,
        desegmenter: Option<Desegmenter<Box<[u8]>>>,
        ret_channel: oneshot::Sender<()>,
    },
}

pub enum JoinError {
    TODO,
}

impl From<AlgorithmError> for JoinError {
    fn from(value: AlgorithmError) -> Self {
        todo!()
    }
}

impl Device {
    pub fn new() -> Self {
        todo!()
    }

    fn recv(&self, endpoint: ExternalEndpoint, packet: &mut [u8]) {
        let mut packet_idx = 0;
        let idx = &mut packet_idx;

        let Some(socket_id) = varu64_try_read(packet, idx) else {
            warn!("received invalid socket id");
            return;
        };

        // if socket_id > SOCKET_ID_RESERVED_MAX {
        //     todo!()
        // }

        // if socket_id > SOCKET_ID_CONFIRM_MESSAGE {
        //     warn!(socket_id, "received unrecognized socket id in reserved range");
        //     return None;
        // };
        // if packet.len() <= HANDSHAKE_ID_LEN {
        //     warn!("received invalid handshake id");
        //     return None;
        // };

        // let handshake_id = u128::from_be_bytes(packet[..HANDSHAKE_ID_LEN].try_into().unwrap()) & HANDSHAKE_ID_MASK;
        // *idx = HANDSHAKE_ID_LEN;
    }

    pub async fn join(&self, invite_code: InviteCode) -> Result<(), JoinError> {
        let mut routes = arrayvec::ArrayVec::new();

        for entrance_endpoint in invite_code.entrance_endpoints {
            let socket_addr = match entrance_endpoint {
                ExternalEndpoint::UdpIpAddrPort40720(ip_addr) => SocketAddr::new(ip_addr, 40720),
                ExternalEndpoint::UdpSocketAddr(socket_addr) => socket_addr,
            };

            let _ = routes.try_push(Route::Udp(socket_addr));
        }

        let (mut sym, mut kem, crypto_len, algorithm_code) = invite_code.algorithms.prep_handshake(&self.secret_key)?;

        // TODO: Move constants.
        let message_len = initialize_len(crypto_len);
        let full_message_len = AAD_LEN + message_len;

        let mut full_message = Vec::with_capacity(full_message_len);

        varu8_write(&mut full_message, 0);

        let handshake_id: u128 = SecureRng.random();
        full_message.extend_from_slice(&handshake_id.to_be_bytes());

        full_message.extend_from_slice(&algorithm_code.to_be_bytes());

        full_message.resize(full_message_len, 0);

        let (aad, message) = full_message.split_at_mut(AAD_LEN);

        let state = AliceInit::initialize(&mut sym, &mut kem, crypto_len, aad, message);

        let segmenter = Segmenter::new_handshake(full_message, HANDSHAKE_ID_END, self.policy.default_ip_mtu);

        for route in &routes {
            match route {
                Route::Udp(socket_addr) => {
                    for segment in &segmenter {
                        let todo = self.udp_socket.send_to(segment, socket_addr).await;
                    }
                }
            }
        }
        let (send, recv) = oneshot::channel();

        let _todo = self.handshakes.insert(
            handshake_id,
            HandshakeState::AliceInit { state, routes, desegmenter: None, ret_channel: send },
        );

        spawn(async move {
            let mut interval = interval(Duration::from_millis(500));
            todo!()
        });

        recv.await.map_err(|e| JoinError::TODO)
    }

    pub fn leave(&self, net_id: NetId) {}
}
