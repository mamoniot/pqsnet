use std::{collections::HashMap, net::SocketAddr};

use crate::{address::ExternalEndpoint, crypto::{DeviceId, InviteCode, NetId}, peer::{Peer, Route}};


pub struct Device {
    pub(crate) peers: HashMap<DeviceId, Peer>,
}

impl Device {
    pub fn new() -> Self {
        todo!()
    }

    pub fn join(&self, invite_code: InviteCode) {
        for entrance_endpoint in invite_code.entrance_endpoint {
            let socket_addr = match entrance_endpoint {
                ExternalEndpoint::UdpIpAddrPort40720(ip_addr) => {
                    SocketAddr::new(ip_addr, 40720)
                }
                ExternalEndpoint::UdpSocketAddr(socket_addr) => {
                    socket_addr
                }
            };

            // let mut routes = arrayvec::ArrayVec::new();
            // routes.push(Route::Udp(socket_addr));
            // let entrance = Peer {
            //     routes,
            // };

            // let entrance_state = AliceState::new()
        }
    }

    pub fn leave(&self, net_id: NetId) {

    }
}
