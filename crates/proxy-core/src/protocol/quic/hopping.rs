use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use anyhow::{Context as _, Result, ensure};
use proxy_config::PortSpec;
use quinn::{
    AsyncUdpSocket, Connection, Endpoint, Runtime, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::{task::JoinHandle, time::sleep};

use super::salamander;

#[derive(Clone)]
pub struct PortHops {
    ports: Arc<[u16]>,
    interval: Duration,
}

impl PortHops {
    pub fn new(ports: &[PortSpec], interval: Option<&str>) -> Result<Option<Self>> {
        if ports.is_empty() {
            ensure!(interval.is_none(), "Hysteria2 hop_interval requires ports");
            return Ok(None);
        }
        let mut selected = vec![false; usize::from(u16::MAX) + 1];
        for port in ports {
            let (first, last) = match port {
                PortSpec::Port(port) => (*port, *port),
                PortSpec::Range(text) => {
                    let (first, last) = text.split_once('-').unwrap_or((text, text));
                    (
                        first
                            .trim()
                            .parse::<u16>()
                            .context("invalid first Hysteria2 port")?,
                        last.trim()
                            .parse::<u16>()
                            .context("invalid last Hysteria2 port")?,
                    )
                }
            };
            ensure!(first > 0 && first <= last, "invalid Hysteria2 port range");
            selected[usize::from(first)..=usize::from(last)].fill(true);
        }
        let ports = selected
            .into_iter()
            .enumerate()
            .filter_map(|(index, selected)| selected.then_some(index as u16))
            .collect::<Vec<_>>();
        let interval = interval
            .map(proxy_config::parse_duration)
            .transpose()?
            .unwrap_or(Duration::from_secs(30));
        ensure!(
            interval >= Duration::from_secs(5),
            "Hysteria2 hop_interval must be at least 5s"
        );
        Ok(Some(Self {
            ports: ports.into(),
            interval,
        }))
    }

    pub fn first_port(&self) -> u16 {
        self.ports[0]
    }

    fn choose(&self, previous: Option<usize>) -> Result<usize> {
        let mut bytes = [0; 4];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| anyhow::anyhow!("UDP port selection randomness unavailable"))?;
        let length = self.ports.len() - usize::from(previous.is_some());
        let index = (u32::from_be_bytes(bytes) as usize) % length;
        Ok(index + usize::from(previous.is_some_and(|previous| index >= previous)))
    }

    pub(super) fn bind(
        &self,
        local: SocketAddr,
        remote: SocketAddr,
        obfs: Option<Arc<str>>,
    ) -> Result<(Endpoint, usize)> {
        let runtime = quinn::default_runtime().context("QUIC requires a Tokio runtime")?;
        let index = self.choose(None)?;
        let socket = socket(local, remote, self.ports[index], obfs.as_ref(), &*runtime)?;
        let mut config = quinn::EndpointConfig::default();
        if obfs.is_some() {
            config.max_udp_payload_size(1452)?;
        }
        let endpoint = Endpoint::new_with_abstract_socket(config, None, socket, runtime)?;
        Ok((endpoint, index))
    }

    pub(super) fn run(
        self,
        endpoint: Endpoint,
        connection: Connection,
        local: SocketAddr,
        remote: SocketAddr,
        mut index: usize,
        obfs: Option<Arc<str>>,
    ) -> Option<JoinHandle<()>> {
        if self.ports.len() < 2 {
            return None;
        }
        let runtime = quinn::default_runtime()?;
        Some(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = connection.closed() => return,
                    _ = sleep(self.interval) => {}
                }
                let Ok(next) = self.choose(Some(index)) else {
                    continue;
                };
                let Ok(socket) = socket(local, remote, self.ports[next], obfs.as_ref(), &*runtime)
                else {
                    continue;
                };
                if endpoint.rebind_abstract(socket).is_ok() {
                    index = next;
                }
            }
        }))
    }
}

fn socket(
    local: SocketAddr,
    remote: SocketAddr,
    port: u16,
    obfs: Option<&Arc<str>>,
    runtime: &dyn Runtime,
) -> Result<Arc<dyn AsyncUdpSocket>> {
    let socket = crate::network::outbound::udp(local, remote.ip())?;
    let io = match obfs {
        Some(password) => {
            Arc::new(salamander::Socket::new(socket, password.clone())?) as Arc<dyn AsyncUdpSocket>
        }
        None => runtime.wrap_udp_socket(socket)?,
    };
    let mut wire_peer = remote;
    wire_peer.set_port(port);
    Ok(Arc::new(Socket {
        io,
        quic_peer: remote,
        wire_peer,
    }))
}

// QUIC keeps a stable peer address. Each socket translates it to one forwarded UDP port.
#[derive(Debug)]
struct Socket {
    io: Arc<dyn AsyncUdpSocket>,
    quic_peer: SocketAddr,
    wire_peer: SocketAddr,
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.io.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let destination = if transmit.destination == self.quic_peer {
            self.wire_peer
        } else {
            transmit.destination
        };
        self.io.try_send(&Transmit {
            destination,
            ecn: transmit.ecn,
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = std::task::ready!(self.io.poll_recv(cx, buffers, meta))?;
        for info in &mut meta[..count] {
            if info.addr == self.wire_peer {
                info.addr = self.quic_peer;
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.io.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.io.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.io.may_fragment()
    }
}
