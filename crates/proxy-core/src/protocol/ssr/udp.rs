use super::{Client, Kind, Server, Settings, chain, crypto::verify, fill};
use crate::protocol::{
    Destination,
    address::connect_udp_address,
    datagram::{self, DatagramBuffer},
};
use anyhow::{Result, ensure};
use std::sync::Arc;
use tokio::net::UdpSocket;

impl Settings {
    fn packet(&self, server: bool, target: &Destination, data: &[u8]) -> Result<Vec<u8>> {
        let mut body = Vec::with_capacity(data.len() + 32);
        target.write_socks(&mut body);
        body.extend_from_slice(data);
        match self.kind {
            Kind::Aes(hash) => {
                if !server {
                    body.extend(self.uid()?.to_le_bytes());
                }
                let key = if server { &self.cipher.key } else { &self.user };
                body.extend_from_slice(&hash.mac(key, &body)[..4]);
            }
            Kind::Chain(_) => chain::udp(self, server, &mut body, true)?,
            _ => {}
        }
        let mut wire = vec![0; self.cipher.iv_len];
        fill(&mut wire)?;
        super::aead::Layer::new(&self.cipher, &wire, true)?.packet(&mut body)?;
        wire.extend(body);
        Ok(wire)
    }
    async fn unpack(&self, server: bool, wire: &[u8]) -> Result<(DatagramBuffer, Destination)> {
        ensure!(wire.len() > self.cipher.iv_len, "short SSR UDP packet");
        let (iv, ciphertext) = wire.split_at(self.cipher.iv_len);
        let mut raw = ciphertext.to_vec();
        super::aead::Layer::new(&self.cipher, iv, false)?.packet(&mut raw)?;
        match self.kind {
            Kind::Aes(hash) => {
                let suffix = if server { 8 } else { 4 };
                ensure!(raw.len() > suffix, "short SSR UDP header");
                let end = raw.len() - 4;
                let key = if server { &self.user } else { &self.cipher.key };
                verify(&raw[end..], &hash.mac(key, &raw[..end]))?;
                if server {
                    self.check_uid(u32::from_le_bytes(raw[end - 4..end].try_into().unwrap()))?;
                }
                raw.truncate(raw.len() - suffix);
            }
            Kind::Chain(_) => chain::udp(self, server, &mut raw, false)?,
            _ => {}
        }
        let mut payload = &raw[..];
        let destination = Destination::read_socks(&mut payload).await?;
        if server {
            self.remember(wire)?;
        }
        let skip = raw.len() - payload.len();
        let mut packet = DatagramBuffer::from(raw);
        packet.advance(skip);
        Ok((packet, destination))
    }
}
impl Server {
    pub(crate) fn encode_udp(&self, target: &Destination, payload: &[u8]) -> Result<Vec<u8>> {
        self.0.packet(true, target, payload)
    }
    pub(crate) async fn decode_udp(&self, wire: &[u8]) -> Result<(DatagramBuffer, Destination)> {
        self.0.unpack(true, wire).await
    }
}
pub struct Datagrams {
    settings: Arc<Settings>,
    socket: UdpSocket,
}
impl Client {
    pub async fn udp(&self) -> Result<Datagrams> {
        let peer = self.resolver.udp_address(&self.server, self.port).await?;
        Ok(Datagrams {
            socket: connect_udp_address(peer).await?,
            settings: self.settings.clone(),
        })
    }
}
impl Datagrams {
    pub async fn send(&mut self, target: &Destination, data: &[u8]) -> Result<()> {
        let wire = self.settings.packet(false, target, data)?;
        self.socket.send(&wire).await?;
        Ok(())
    }
    pub async fn receive(&mut self) -> Result<(DatagramBuffer, Destination)> {
        let wire = datagram::receive(&self.socket).await?;
        self.settings.unpack(false, &wire).await
    }
}
