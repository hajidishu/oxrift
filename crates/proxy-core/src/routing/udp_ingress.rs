use std::{net::SocketAddr, vec::IntoIter};

use anyhow::Result;
use proxy_config::SniffProtocol;
use tokio::sync::mpsc;

use super::{Router, Sniffed};
use crate::{
    protocol::{
        Destination,
        datagram::{DatagramBuffer, DatagramLink},
    },
    relay::BufferBudget,
};

// One queue per logical association and original destination. Keep the original
// packets (and their budget permits) until the normal relay consumes them.
pub struct UdpPackets<T> {
    pending: IntoIter<T>,
    incoming: mpsc::Receiver<T>,
}

impl<T> UdpPackets<T> {
    pub async fn recv(&mut self) -> Option<T> {
        if let Some(packet) = self.pending.next() {
            if self.pending.len() == 0 {
                self.pending = Default::default();
            }
            return Some(packet);
        }
        self.incoming.recv().await
    }
}

impl Router {
    pub fn inspect_udp(&self, inbound: &str, target: &Destination) -> bool {
        self.proxy_sniffer(inbound, target)
            .is_some_and(|s| s.port(SniffProtocol::Quic, target.port))
    }

    pub async fn udp_packets<T>(
        &self,
        inbound: &str,
        target: &Destination,
        mut incoming: mpsc::Receiver<T>,
        payload: impl Fn(&T) -> &[u8],
        budget: &BufferBudget,
    ) -> (UdpPackets<T>, Option<Sniffed>) {
        let (pending, found) = match self.proxy_sniffer(inbound, target) {
            Some(s) => s.udp(&mut incoming, payload, target.port, budget).await,
            None => (Vec::new(), None),
        };
        (
            UdpPackets {
                pending: pending.into_iter(),
                incoming,
            },
            found,
        )
    }

    pub async fn udp_tunnel(
        &self,
        inbound: &str,
        peer: SocketAddr,
        target: &Destination,
        found: Option<&Sniffed>,
        association: Option<u64>,
    ) -> Result<UdpTunnel> {
        let (route, redirect) = self
            .udp_selection(inbound, peer, target, None, found)
            .await?;
        let link = self
            .open_udp(route, redirect.as_ref().unwrap_or(target), association)
            .await?;
        Ok(UdpTunnel::new(link, redirect))
    }
}

pub struct UdpTunnel {
    link: DatagramLink,
    redirect: Option<Destination>,
}

impl UdpTunnel {
    pub fn new(link: DatagramLink, redirect: Option<Destination>) -> Self {
        Self { link, redirect }
    }

    pub async fn send(&mut self, original: &Destination, data: &[u8]) -> Result<()> {
        self.link
            .send(self.redirect.as_ref().unwrap_or(original), data)
            .await
    }

    pub async fn receive(&mut self) -> Result<DatagramBuffer> {
        self.link.receive().await
    }

    pub async fn receive_from(&mut self) -> Result<(DatagramBuffer, Option<Destination>)> {
        let (data, source) = self.link.receive_from().await?;
        // The client still identifies this flow by the originally requested endpoint.
        Ok((
            data,
            if self.redirect.is_some() {
                None
            } else {
                source
            },
        ))
    }
}
