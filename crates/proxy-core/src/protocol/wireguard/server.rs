use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use super::{BATCH, key};
use crate::{
    network::Stack,
    protocol::{
        datagram::tune_receive_queue,
        ip_tunnel::{Flows, Forward},
    },
    users::{Session, Users, synthetic_uid},
};
use anyhow::{Result, ensure};
use boringtun::{
    noise::{Packet, Tunn, TunnResult, handshake::parse_handshake_anon, rate_limiter::RateLimiter},
    x25519::{PublicKey, StaticSecret},
};
use bytes::Bytes;
use ipnet::IpNet;
use proxy_config::WireGuardInbound;
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    time::{MissedTickBehavior, interval, sleep},
};
use zeroize::Zeroizing;

struct Peer {
    public: PublicKey,
    psk: Option<Zeroizing<[u8; 32]>>,
    keepalive: Option<u16>,
}

struct Active {
    tunnel: Tunn,
    endpoint: Option<SocketAddr>,
    session: Option<Arc<Session>>,
}

pub struct Server {
    private: StaticSecret,
    public: PublicKey,
    peers: Vec<Peer>,
    identities: HashMap<[u8; 32], usize>,
    ranges: BTreeMap<IpAddr, (IpNet, usize)>,
    addresses: Vec<IpAddr>,
    mtu: usize,
}

impl Server {
    pub fn new(settings: WireGuardInbound, base: &Path) -> Result<Self> {
        let private = StaticSecret::from(key(&Zeroizing::new(settings.private_key.read(base)?))?);
        let public = PublicKey::from(&private);
        let mtu = settings.mtu.unwrap_or(1408) as usize;
        ensure!((1280..=9000).contains(&mtu), "invalid WireGuard MTU");
        let mut addresses = Vec::<IpAddr>::new();
        for cidr in settings.addresses {
            let ip = cidr.addr();
            ensure!(
                !ip.is_multicast()
                    && !ip.is_unspecified()
                    && !addresses
                        .iter()
                        .any(|other| other.is_ipv4() == ip.is_ipv4()),
                "invalid or repeated WireGuard address family"
            );
            addresses.push(ip);
        }
        ensure!(
            !addresses.is_empty() && (1..=0xff_ffff).contains(&settings.peers.len()),
            "WireGuard needs addresses and peers"
        );
        let mut ranges = BTreeMap::new();
        let mut identities = HashMap::new();
        let mut peers = Vec::new();
        for (name, p) in settings.peers {
            let id = peers.len();
            let pk = PublicKey::from(key(&p.public_key)?);
            ensure!(
                pk != public
                    && private.diffie_hellman(&pk).was_contributory()
                    && identities.insert(pk.to_bytes(), id).is_none(),
                "invalid or duplicate public key for {name}"
            );
            ensure!(!p.allowed_ips.is_empty(), "missing allowed_ips for {name}");
            for net in p.allowed_ips {
                ensure!(
                    addresses
                        .iter()
                        .any(|a| a.is_ipv4() == net.addr().is_ipv4())
                        && !addresses.iter().any(|a| net.contains(a)),
                    "invalid allowed_ips for {name}"
                );
                ensure!(
                    ranges.insert(net.network(), (net, id)).is_none(),
                    "duplicate WireGuard peer subnet"
                );
            }
            let psk = p
                .pre_shared_key
                .map(|s| key(&Zeroizing::new(s.read(base)?)).map(Zeroizing::new))
                .transpose()?;
            peers.push(Peer {
                public: pk,
                psk,
                keepalive: p.persistent_keepalive.filter(|&n| n != 0),
            });
        }
        let mut prev = None::<IpNet>;
        for (net, _) in ranges.values() {
            ensure!(
                prev.is_none_or(|p| !p.contains(&net.network())),
                "overlapping WireGuard peer subnets"
            );
            prev = Some(*net);
        }
        Ok(Self {
            private,
            public,
            mtu,
            peers,
            identities,
            ranges,
            addresses,
        })
    }

    fn owner(&self, ip: IpAddr) -> Option<usize> {
        let (_, (range, id)) = self.ranges.range(..=ip).next_back()?;
        range.contains(&ip).then_some(*id)
    }

    fn identify(&self, packet: Packet<'_>) -> Option<usize> {
        let index = match packet {
            Packet::HandshakeInit(init) => {
                let identity = parse_handshake_anon(&self.private, &self.public, &init).ok()?;
                return self.identities.get(&identity.peer_static_public).copied();
            }
            Packet::HandshakeResponse(response) => response.receiver_idx,
            Packet::PacketData(data) => data.receiver_idx,
            Packet::PacketCookieReply(cookie) => cookie.receiver_idx,
        };
        ((index >> 8) as usize).checked_sub(1)
    }

    pub async fn serve(&self, socket: UdpSocket, forward: Forward, users: &Users) -> Result<()> {
        tune_receive_queue(&socket);
        let stack = Stack::new(&self.addresses, true, self.mtu, 4096)?;
        let (tx, mut rx) = mpsc::channel::<Bytes>(128);
        let mut flows = Flows::new(self.mtu, move |p| {
            let _ = tx.try_send(p);
        });
        let mut network = Network {
            config: self,
            users,
            socket: &socket,
            active: HashMap::new(),
            limiter: RateLimiter::new(&self.public, 128),
            output: vec![0; 65568],
        };
        let mut tick = interval(Duration::from_millis(250));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut input = vec![0; 65536];

        let mut wake = Duration::ZERO;
        let mut frames = Vec::with_capacity(BATCH);
        let mut packets = Vec::new();
        loop {
            tokio::select! {
                _=forward.stop.cancelled()=>break,
                _=stack.update.notified()=>{},
                _=sleep(wake)=>{},
                _=flows.tasks.join_next(),if !flows.tasks.is_empty()=>flows.reap(),
                _=rx.recv_many(&mut packets, BATCH)=>{},
                _=tick.tick()=>{
                    network.limiter.reset_count();
                    for state in network.active.values_mut(){
                        if let Some(to)=state.endpoint && let TunnResult::WriteToNetwork(data)=state.tunnel.update_timers(&mut network.output) {
                            let _=socket.send_to(data,to).await;
                        }
                    }
                    network.active.retain(|_,s|!s.tunnel.is_expired());
                }
                received=socket.recv_from(&mut input)=>{
                    let (size,addr)=match received {
                        Err(e) if e.kind()==std::io::ErrorKind::ConnectionReset=>continue,
                        result=>result?,
                    };
                    let mut next = (size, addr);
                    // Never wait to fill a batch. Return to select for timers and other peers.
                    for index in 0..BATCH {
                        let (size, addr) = next;
                        let tasks = flows.tasks.len();
                        if let Some((packet,ip,session)) = network.receive(&input[..size], addr).await
                            && let Some(frame) = flows.dispatch(&forward, &stack, packet, &[ip], Some(session)) {
                            frames.push(frame);
                            // Bind a new listening socket to its SYN before another peer can open one.
                            if flows.tasks.len() != tasks { break; }
                        }
                        if index + 1 == BATCH { break; }
                        next = match socket.try_recv_from(&mut input) {
                            Ok(value) => value,
                            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::ConnectionReset) => break,
                            Err(e) => return Err(e.into()),
                        };
                    }
                }
            }
            wake = stack.pump_into(frames.drain(..), &mut packets);
            for packet in packets.drain(..) {
                let Some(id) = Tunn::dst_address(&packet).and_then(|ip| self.owner(ip)) else {
                    continue;
                };
                let Some(state) = network.active.get_mut(&id) else {
                    continue;
                };
                if let Some(remote) = state.endpoint
                    && let TunnResult::WriteToNetwork(wire) =
                        state.tunnel.encapsulate(&packet, &mut network.output)
                {
                    let _ = socket.send_to(wire, remote).await;
                }
            }
        }
        stack.shutdown();
        Ok(())
    }
}

struct Network<'a> {
    config: &'a Server,
    users: &'a Users,
    socket: &'a UdpSocket,
    limiter: RateLimiter,
    active: HashMap<usize, Active>,
    output: Vec<u8>,
}

impl Network<'_> {
    async fn receive(
        &mut self,
        data: &[u8],
        addr: SocketAddr,
    ) -> Option<(Bytes, IpAddr, Arc<Session>)> {
        let packet = match self
            .limiter
            .verify_packet(Some(addr.ip()), data, &mut self.output)
        {
            Ok(packet) => packet,
            Err(TunnResult::WriteToNetwork(reply)) => {
                let _ = self.socket.send_to(reply, addr).await;
                return None;
            }
            Err(_) => return None,
        };
        let init = matches!(packet, Packet::HandshakeInit(_));
        let cookie = matches!(packet, Packet::PacketCookieReply(_));
        let id = self.config.identify(packet)?;
        if init {
            let peer = &self.config.peers[id];
            self.active.entry(id).or_insert_with(|| Active {
                tunnel: Tunn::new(
                    self.config.private.clone(),
                    peer.public,
                    peer.psk.as_deref().copied(),
                    peer.keepalive,
                    id as u32 + 1,
                    None,
                ),
                endpoint: None,
                session: None,
            });
        }
        let state = self.active.get_mut(&id)?;
        let mut wire = data;
        loop {
            let (payload, ip) =
                match state
                    .tunnel
                    .decapsulate(Some(addr.ip()), wire, &mut self.output)
                {
                    TunnResult::WriteToNetwork(reply) => {
                        if !cookie && !wire.is_empty() && reply.first() != Some(&3) {
                            state.endpoint = Some(addr);
                        }
                        let _ = self.socket.send_to(reply, addr).await;
                        wire = &[];
                        continue;
                    }
                    TunnResult::WriteToTunnelV4(body, ip) => (body, IpAddr::V4(ip)),
                    TunnResult::WriteToTunnelV6(body, ip) => (body, IpAddr::V6(ip)),
                    TunnResult::Done => {
                        if !cookie && !wire.is_empty() {
                            state.endpoint = Some(addr);
                        }
                        break;
                    }
                    TunnResult::Err(_) => break,
                };
            if self.config.owner(ip) != Some(id)
                || payload.len() > self.config.mtu
                || ip.is_unspecified()
                || ip.is_multicast()
            {
                break;
            }
            state.endpoint = Some(addr);
            if state.session.is_none() {
                state.session = Some(Arc::new(
                    self.users
                        .connect_exact(synthetic_uid(id as u64 + 1), addr.ip())
                        .ok()?,
                ));
            }
            return Some((Bytes::copy_from_slice(payload), ip, state.session.clone()?));
        }
        None
    }
}
