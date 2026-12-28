mod server;
pub use server::Server;
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{Arc, Weak},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use boringtun::{
    noise::{Tunn, TunnResult, errors::WireGuardError},
    x25519::{PublicKey, StaticSecret},
};
use bytes::Bytes;
use ipnet::IpNet;
use proxy_config::{Outbound, Security, Transport};
use tokio::{
    net::UdpSocket,
    sync::Mutex,
    time::{MissedTickBehavior, interval, sleep},
};
use zeroize::Zeroizing;

use super::{
    Destination,
    ip_tunnel::{Datagrams, Session},
};
use crate::{
    Stream,
    dns::NodeResolver,
    network::{Stack, outbound, source},
};

const BATCH: usize = 8;

pub(crate) struct Client {
    server: String,
    port: u16,
    resolver: NodeResolver,
    private: StaticSecret,
    public: PublicKey,
    psk: Option<Zeroizing<[u8; 32]>>,
    keepalive: Option<u16>,
    addresses: Vec<IpAddr>,
    allowed: Vec<IpNet>,
    dns: Option<Vec<IpAddr>>,
    mtu: usize,
    sessions: Mutex<source::Cache<Arc<Session>>>,
}

fn key(value: &str) -> Result<[u8; 32]> {
    let bytes = Zeroizing::new(
        STANDARD
            .decode(value.trim())
            .context("invalid WireGuard key encoding")?,
    );
    ensure!(
        bytes.len() == 32 && bytes.iter().any(|&b| b != 0),
        "WireGuard keys must be 32 bytes and not all zero"
    );
    Ok(bytes.as_slice().try_into().unwrap())
}

impl Client {
    pub fn new(config: Outbound, base: &Path, resolver: NodeResolver) -> Result<Self> {
        ensure!(
            matches!(config.transport, Transport::Raw) && matches!(config.security, Security::None),
            "WireGuard uses native UDP and encryption"
        );
        let server = config
            .server
            .filter(|v| !v.is_empty())
            .context("WireGuard requires server")?;
        let port = config.port.unwrap_or(51820);
        let w = config.wireguard.context("wireguard settings required")?;
        let mtu = w.mtu.unwrap_or(1408) as usize;
        ensure!(
            port != 0 && (1280..=9000).contains(&mtu),
            "invalid WireGuard port or MTU"
        );
        let mut addresses = Vec::<IpAddr>::new();
        for addr in w.addresses {
            let ip = addr.addr();
            ensure!(
                !ip.is_multicast()
                    && !ip.is_unspecified()
                    && !addresses.iter().any(|a| a.is_ipv4() == ip.is_ipv4()),
                "WireGuard requires one unicast address per family"
            );
            addresses.push(ip);
        }
        ensure!(!addresses.is_empty(), "empty WireGuard address list");
        if let Some(dns) = &w.remote_nameserver {
            ensure!(
                dns.len() <= 8 && dns.iter().all(|a| !a.is_multicast() && !a.is_unspecified()),
                "invalid wireguard.remote_nameserver"
            );
        }
        let private = StaticSecret::from(key(&Zeroizing::new(w.private_key.read(base)?))?);
        let public = PublicKey::from(key(&w.public_key)?);
        ensure!(
            private.diffie_hellman(&public).was_contributory()
                && public != PublicKey::from(&private),
            "invalid WireGuard peer public key"
        );
        let psk = w
            .pre_shared_key
            .map(|s| key(&Zeroizing::new(s.read(base)?)).map(Zeroizing::new))
            .transpose()?;
        Ok(Self {
            server,
            port,
            resolver,
            private,
            public,
            psk,
            keepalive: w.persistent_keepalive.filter(|&v| v != 0),
            addresses,
            allowed: w.allowed_ips,
            dns: w.remote_nameserver,
            mtu,
            sessions: Mutex::new(source::Cache::new()),
        })
    }

    async fn session(&self) -> Result<Arc<Session>> {
        let source = source::current();
        let mut sessions = self.sessions.lock().await;
        if let Some(cached) = sessions
            .get(&source)
            .filter(|s| !s.stack.closed.is_cancelled())
        {
            return Ok(cached.clone());
        }
        let peer = self.resolver.udp_address(&self.server, self.port).await?;
        let local = if peer.is_ipv4() {
            SocketAddr::from(([0; 4], 0))
        } else {
            SocketAddr::from(([0; 16], 0))
        };
        let socket = outbound::udp_async(local, peer.ip())?;
        socket.connect(peer).await?;
        let stack = Stack::new(&self.addresses, false, self.mtu, 4096)?;
        let mut index = [0; 4];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut index)
            .map_err(|_| anyhow::anyhow!("WireGuard random unavailable"))?;
        let tunnel = Tunn::new(
            self.private.clone(),
            self.public,
            self.psk.as_deref().copied(),
            self.keepalive,
            u32::from_ne_bytes(index),
            None,
        );
        let session = Arc::new(Session {
            stack: stack.clone(),
            assigned: self.addresses.clone(),
            allowed: self.allowed.clone(),
        });
        let network = Arc::downgrade(&stack);
        let allowed = self.allowed.clone();
        tokio::spawn(async move {
            let _ = drive(&network, socket, peer.ip(), tunnel, allowed).await;
            if let Some(stack) = network.upgrade() {
                stack.shutdown();
            }
        });
        sessions.put(source, session.clone());
        Ok(session)
    }

    pub async fn connect(&self, target: &Destination) -> Result<Stream> {
        self.session()
            .await?
            .connect(target, self.dns.as_deref())
            .await
    }
    pub async fn udp(&self, target: &Destination) -> Result<Datagrams> {
        self.session()
            .await?
            .datagrams(target, self.dns.as_deref())
            .await
    }
}

async fn drive(
    network: &Weak<Stack>,
    socket: UdpSocket,
    peer: IpAddr,
    mut tunnel: Tunn,
    allowed: Vec<IpNet>,
) -> Result<()> {
    let (update, stop) = {
        let stack = network.upgrade().context("WireGuard closed")?;
        (stack.update.clone(), stack.closed.clone())
    };
    let mut tick = interval(Duration::from_millis(250));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut wake = Duration::ZERO;
    let mut input = vec![0; 65536];
    let mut output = vec![0; 65536 + 32];
    let mut packets = Vec::new();
    loop {
        let mut frame = None;
        tokio::select! {
            _=stop.cancelled()=>break,
            _=update.notified()=>{},
            _=sleep(wake)=>{},
            _=tick.tick()=>match tunnel.update_timers(&mut output) {
                TunnResult::WriteToNetwork(data)=>{socket.send(data).await?;}
                TunnResult::Err(WireGuardError::ConnectionExpired)=>break,
                _=>{}
            },
            len=socket.recv(&mut input)=>{
                let len=len?;
                if len==0 {continue;}
                let mut packet=&input[..len];
                loop {
                    let (data,ip)=match tunnel.decapsulate(Some(peer),packet,&mut output) {
                        TunnResult::WriteToNetwork(data)=>{socket.send(data).await?;packet=&[];continue;}
                        TunnResult::WriteToTunnelV4(data,ip)=>(data,IpAddr::V4(ip)),
                        TunnResult::WriteToTunnelV6(data,ip)=>(data,IpAddr::V6(ip)),
                        _=>break,
                    };
                    if allowed.is_empty() || allowed.iter().any(|n|n.contains(&ip)) {
                        frame=Some(Bytes::copy_from_slice(data));
                    }
                    break;
                }
            }
        }
        let Some(stack) = network.upgrade() else {
            break;
        };
        wake = stack.pump_into(frame, &mut packets);
        for packet in packets.drain(..) {
            match tunnel.encapsulate(&packet, &mut output) {
                TunnResult::WriteToNetwork(wire) => {
                    socket.send(wire).await?;
                }
                TunnResult::Err(e) => bail!("WireGuard packet failed: {e:?}"),
                _ => {}
            }
        }
    }
    Ok(())
}
