use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use anyhow::{Result, ensure};
use bytes::Bytes;
use proxy_config::UdpRelayMode;
use quinn::Connection;

use crate::protocol::{Destination, hysteria2, tuic};

const MAX_PACKET: usize = 65_507;
const MAX_INCOMPLETE: usize = 16;
const REASSEMBLY_TTL: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug)]
pub enum Wire {
    Hysteria2,
    Tuic,
}

pub struct Fragment {
    pub session: u32,
    pub packet: u16,
    pub count: u8,
    pub index: u8,
    pub destination: Option<Destination>,
    pub data: Bytes,
}

pub struct Packet {
    pub session: u32,
    pub destination: Destination,
    pub data: Bytes,
}

impl Wire {
    pub fn decode(self, data: Bytes) -> Result<Fragment> {
        match self {
            Self::Hysteria2 => hysteria2::decode_packet(data),
            Self::Tuic => tuic::decode_packet(data),
        }
    }

    fn encode(self, fragment: &Fragment) -> Result<Bytes> {
        match self {
            Self::Hysteria2 => hysteria2::encode_packet(fragment),
            Self::Tuic => tuic::encode_packet(fragment),
        }
    }

    pub async fn send(
        self,
        connection: &Connection,
        mode: UdpRelayMode,
        session: u32,
        packet: u16,
        destination: Destination,
        data: Bytes,
    ) -> Result<()> {
        ensure!(data.len() <= MAX_PACKET, "UDP payload is too large");
        let mut fragment = Fragment {
            session,
            packet,
            count: 1,
            index: 0,
            destination: Some(destination),
            data,
        };
        let first = self.encode(&fragment)?;
        if mode == UdpRelayMode::Quic {
            let mut stream = connection.open_uni().await?;
            stream.write_all(&first).await?;
            stream.finish()?;
            return Ok(());
        }
        let maximum = connection
            .max_datagram_size()
            .ok_or_else(|| anyhow::anyhow!("QUIC datagrams unavailable"))?;
        if first.len() <= maximum {
            connection.send_datagram(first)?;
            return Ok(());
        }
        let header = first.len() - fragment.data.len();
        let chunk = maximum
            .checked_sub(header)
            .filter(|size| *size > 0)
            .ok_or_else(|| anyhow::anyhow!("UDP fragment header exceeds datagram size"))?;
        let data = std::mem::take(&mut fragment.data);
        fragment.count = data.len().div_ceil(chunk).try_into()?;
        for (index, offset) in (0..data.len()).step_by(chunk).enumerate() {
            fragment.index = index as u8;
            if index > 0 && matches!(self, Self::Tuic) {
                fragment.destination = None;
            }
            fragment.data = data.slice(offset..(offset + chunk).min(data.len()));
            connection.send_datagram(self.encode(&fragment)?)?;
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct Reassembly {
    pending: HashMap<(u32, u16), Partial>,
}

struct Partial {
    start: Instant,
    destination: Option<Destination>,
    fragments: Vec<Option<Bytes>>,
    remaining: usize,
    size: usize,
}

impl Reassembly {
    pub fn discard_session(&mut self, session: u32) {
        self.pending.retain(|(id, _), _| *id != session);
    }

    pub fn push(&mut self, fragment: Fragment) -> Option<Packet> {
        if fragment.data.len() > MAX_PACKET {
            return None;
        }
        if fragment.count == 1 {
            return Some(Packet {
                session: fragment.session,
                destination: fragment.destination?,
                data: fragment.data,
            });
        }
        if fragment.count == 0 || fragment.index >= fragment.count || fragment.data.is_empty() {
            return None;
        }
        let key = (fragment.session, fragment.packet);
        let now = Instant::now();
        self.pending
            .retain(|_, partial| now.duration_since(partial.start) < REASSEMBLY_TTL);
        if self.pending.len() >= MAX_INCOMPLETE && !self.pending.contains_key(&key) {
            return None;
        }
        let partial = self.pending.entry(key).or_insert_with(|| Partial {
            start: now,
            destination: None,
            fragments: vec![None; fragment.count as usize],
            remaining: fragment.count as usize,
            size: 0,
        });
        if partial.fragments.len() != fragment.count as usize {
            return None;
        }
        let part = &mut partial.fragments[fragment.index as usize];
        if part.is_some() {
            return None;
        }
        partial.size = partial.size.saturating_add(fragment.data.len());
        if partial.size > MAX_PACKET {
            self.pending.remove(&key);
            return None;
        }
        if fragment.index == 0 {
            partial.destination = fragment.destination;
        }
        *part = Some(fragment.data);
        partial.remaining -= 1;
        if partial.remaining != 0 {
            return None;
        }
        let partial = self.pending.remove(&key)?;
        let destination = partial.destination?;
        let mut data = Vec::with_capacity(partial.size);
        for part in partial.fragments {
            data.extend_from_slice(&part?);
        }
        Some(Packet {
            session: fragment.session,
            destination,
            data: data.into(),
        })
    }
}
