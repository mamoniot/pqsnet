use std::{collections::HashMap, net::SocketAddr};

use bytes::Bytes;
use psqnet_transport::{AliceInit, initialize_len};
use rand::RngExt;

use crate::{
    address::ExternalEndpoint,
    crypto::{AlgorithmError, DeviceId, HANDSHAKE_AAD_SALT, InviteCode, NetId, SecureRng, SupportedSecretKey},
    peer::{Peer, PeerState, Route},
};

pub struct Device {
    pub(crate) secret_key: SupportedSecretKey,
    pub(crate) peers: HashMap<DeviceId, Peer>,
}

pub enum JoinError {}

impl From<AlgorithmError> for JoinError {
    fn from(value: AlgorithmError) -> Self {
        todo!()
    }
}

impl Device {
    pub fn new() -> Self {
        todo!()
    }

    pub async fn join(&self, invite_code: InviteCode) -> Result<(), JoinError> {
        let mut routes = arrayvec::ArrayVec::new();

        for entrance_endpoint in invite_code.entrance_endpoint {
            let socket_addr = match entrance_endpoint {
                ExternalEndpoint::UdpIpAddrPort40720(ip_addr) => SocketAddr::new(ip_addr, 40720),
                ExternalEndpoint::UdpSocketAddr(socket_addr) => socket_addr,
            };

            let _ = routes.try_push(Route::Udp(socket_addr));
        }

        let (mut sym, mut kem, crypto_len, algorithm_code) = invite_code.algorithms.prep_handshake(&self.secret_key)?;

        // TODO: Move constants.
        let aad_len = HANDSHAKE_AAD_SALT.len() + 1 + 16 + 8;
        let message_len = initialize_len(crypto_len);
        let full_message_len = aad_len + message_len;

        let mut full_message = Vec::with_capacity(full_message_len);
        full_message.extend_from_slice(HANDSHAKE_AAD_SALT);

        full_message.push(0);

        let handshake_id: u128 = SecureRng.random();
        full_message.extend_from_slice(&handshake_id.to_be_bytes());

        full_message.extend_from_slice(&Into::<u64>::into(algorithm_code).to_be_bytes());

        full_message.resize(full_message_len, 0);

        let (aad, message) = full_message.split_at_mut(aad_len);

        let handshake = AliceInit::initialize(&mut sym, &mut kem, crypto_len, aad, message);

        let full_message = Bytes::from(full_message).split_off(HANDSHAKE_AAD_SALT.len());
        let entrance = Peer {
            routes,
            state: PeerState::AliceInit { handshake, full_message },
        };
        Ok(())
    }

    pub fn leave(&self, net_id: NetId) {}
}
