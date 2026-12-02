use std::{
    collections::HashMap,
    future::poll_fn,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll},
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, ensure};
use bytes::Bytes;
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::{tcp, udp},
    time::Instant as Timestamp,
    wire::{HardwareAddress, IpCidr, IpEndpoint, IpListenEndpoint},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Notify,
};
use tokio_util::sync::CancellationToken;

use crate::protocol::datagram::DatagramBuffer;

use super::capsules::Capsule;

pub(super) const MTU: usize = 1280;
const TCP_BUFFER: usize = 16 * 1024;
const UDP_QUEUE: usize = 4;
const MAX_FLOWS: usize = 256;
const TIME_WAIT: Duration = Duration::from_secs(12);

#[derive(Default)]
struct PacketIo {
    input: Option<Bytes>,
    output: Vec<Bytes>,
}

struct Receive(Bytes);
struct Transmit<'a>(&'a mut Vec<Bytes>);

impl Device for PacketIo {
    type RxToken<'a> = Receive;
    type TxToken<'a> = Transmit<'a>;

    fn receive(&mut self, _: Timestamp) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        Some((Receive(self.input.take()?), Transmit(&mut self.output)))
    }

    fn transmit(&mut self, _: Timestamp) -> Option<Self::TxToken<'_>> {
        (self.output.len() < 64).then_some(Transmit(&mut self.output))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps
    }
}

impl RxToken for Receive {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, process: F) -> R {
        process(&self.0)
    }
}

impl TxToken for Transmit<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, length: usize, process: F) -> R {
        let mut packet = vec![0; length];
        let result = process(&mut packet);
        self.0.push(packet.into());
        result
    }
}

struct SocketState {
    local_port: Option<u16>,
    incoming: Option<(SocketAddr, SocketAddr)>,
    closed: Option<Instant>,
}

struct State {
    network: Interface,
    device: PacketIo,
    sockets: SocketSet<'static>,
    tcp: HashMap<SocketHandle, SocketState>,
    incoming: HashMap<(SocketAddr, SocketAddr), SocketHandle>,
    udp: HashMap<SocketHandle, u16>,
    next_port: u16,
}

pub(super) struct Stack {
    start: Instant,
    state: Mutex<State>,
    pub update: Arc<Notify>,
    pub closed: CancellationToken,
}

impl Stack {
    pub fn new(ips: &[IpAddr], server: bool) -> Result<Arc<Self>> {
        let mut device = PacketIo::default();
        let mut config = Config::new(HardwareAddress::Ip);
        let mut seed = [0; 8];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut seed)
            .map_err(|_| anyhow::anyhow!("MASQUE network randomness unavailable"))?;
        config.random_seed = u64::from_ne_bytes(seed);
        let mut network = Interface::new(config, &mut device, Timestamp::ZERO);
        network.set_any_ip(server);
        for ip in ips.iter().copied() {
            network.update_ip_addrs(|addresses| {
                addresses
                    .push(IpCidr::new(ip.into(), if ip.is_ipv4() { 32 } else { 128 }))
                    .expect("at most one address per family");
            });
            match ip {
                IpAddr::V4(ip) => network.routes_mut().add_default_ipv4_route(ip)?,
                IpAddr::V6(ip) => network.routes_mut().add_default_ipv6_route(ip)?,
            };
        }
        Ok(Arc::new(Self {
            start: Instant::now(),
            state: Mutex::new(State {
                network,
                device,
                sockets: SocketSet::new(Vec::new()),
                tcp: HashMap::new(),
                incoming: HashMap::new(),
                udp: HashMap::new(),
                next_port: 49_152 + u16::from_ne_bytes([seed[0], seed[1]]) % 16_383,
            }),
            update: Arc::new(Notify::new()),
            closed: CancellationToken::new(),
        }))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("MASQUE network lock poisoned")
    }

    pub fn pump(&self, input: Option<Bytes>) -> (Vec<Bytes>, Duration) {
        let mut state = self.state();
        let now = Instant::now();
        let timestamp = Timestamp::from_millis(now.duration_since(self.start).as_millis() as i64);
        let State {
            network,
            device,
            sockets,
            ..
        } = &mut *state;
        device.input = input;
        network.poll(timestamp, device, sockets);
        let delay = network
            .poll_delay(timestamp, sockets)
            .map(Duration::from)
            .unwrap_or(Duration::from_secs(2))
            .min(Duration::from_secs(2));
        let packets = std::mem::take(&mut device.output);
        state.reap(now);
        (packets, delay)
    }

    pub fn shutdown(&self) {
        self.closed.cancel();
        let mut state = self.state();
        let State {
            sockets, tcp, udp, ..
        } = &mut *state;
        for &handle in tcp.keys() {
            sockets.get_mut::<tcp::Socket>(handle).abort();
        }
        for &handle in udp.keys() {
            sockets.get_mut::<udp::Socket>(handle).close();
        }
    }

    pub fn client_tcp(self: &Arc<Self>, source: IpAddr, target: SocketAddr) -> Result<Tcp> {
        let mut state = self.state();
        let port = state.allocate_port()?;
        let mut socket = tcp_socket();
        socket.connect(
            state.network.context(),
            IpEndpoint::new(target.ip().into(), target.port()),
            IpListenEndpoint {
                addr: Some(source.into()),
                port,
            },
        )?;
        let handle = state.sockets.add(socket);
        state.tcp.insert(
            handle,
            SocketState {
                local_port: Some(port),
                incoming: None,
                closed: None,
            },
        );
        self.update.notify_one();
        Ok(Tcp {
            stack: self.clone(),
            handle,
        })
    }

    pub fn accept_tcp(
        self: &Arc<Self>,
        source: SocketAddr,
        target: SocketAddr,
    ) -> Result<Option<Tcp>> {
        let mut state = self.state();
        let tuple = (source, target);
        if state.incoming.contains_key(&tuple) {
            return Ok(None);
        }
        ensure!(state.tcp.len() < MAX_FLOWS, "MASQUE TCP flow limit reached");
        let mut socket = tcp_socket();
        socket.listen(IpListenEndpoint {
            addr: Some(target.ip().into()),
            port: target.port(),
        })?;
        let handle = state.sockets.add(socket);
        state.tcp.insert(
            handle,
            SocketState {
                local_port: None,
                incoming: Some(tuple),
                closed: None,
            },
        );
        state.incoming.insert(tuple, handle);
        Ok(Some(Tcp {
            stack: self.clone(),
            handle,
        }))
    }

    pub fn client_udp(self: &Arc<Self>, source: IpAddr) -> Result<Udp> {
        let mut state = self.state();
        let port = state.allocate_port()?;
        let buffer = || {
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_QUEUE],
                vec![0; UDP_QUEUE * MTU],
            )
        };
        let mut socket = udp::Socket::new(buffer(), buffer());
        socket.bind(IpListenEndpoint {
            addr: Some(source.into()),
            port,
        })?;
        let handle = state.sockets.add(socket);
        state.udp.insert(handle, port);
        Ok(Udp {
            stack: self.clone(),
            handle,
        })
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        self.closed.cancel();
    }
}

impl State {
    fn allocate_port(&mut self) -> Result<u16> {
        ensure!(
            self.tcp.len() + self.udp.len() < MAX_FLOWS,
            "MASQUE tunnel flow limit reached"
        );
        loop {
            let port = self.next_port;
            self.next_port = self.next_port.checked_add(1).unwrap_or(49_152);
            if !self.udp.values().any(|existing| *existing == port)
                && !self
                    .tcp
                    .values()
                    .any(|existing| existing.local_port == Some(port))
            {
                return Ok(port);
            }
        }
    }

    fn reap(&mut self, now: Instant) {
        let sockets = &mut self.sockets;
        let incoming = &mut self.incoming;
        self.tcp.retain(|handle, flow| {
            let Some(closed) = flow.closed else {
                return true;
            };
            if now.duration_since(closed) < TIME_WAIT
                && sockets.get::<tcp::Socket>(*handle).is_open()
            {
                return true;
            }
            if let Some(tuple) = flow.incoming {
                incoming.remove(&tuple);
            }
            sockets.remove(*handle);
            false
        });
    }
}

fn tcp_socket() -> tcp::Socket<'static> {
    let buffer = || tcp::SocketBuffer::new(vec![0; TCP_BUFFER]);
    let mut socket = tcp::Socket::new(buffer(), buffer());
    socket.set_nagle_enabled(false);
    socket
}

pub(super) struct Tcp {
    stack: Arc<Stack>,
    handle: SocketHandle,
}

impl Tcp {
    pub async fn ready(&self) -> io::Result<()> {
        poll_fn(|cx| {
            self.with_socket(|socket| match socket.state() {
                tcp::State::Established | tcp::State::CloseWait => Poll::Ready(Ok(())),
                tcp::State::Listen | tcp::State::SynSent | tcp::State::SynReceived => {
                    socket.register_send_waker(cx.waker());
                    Poll::Pending
                }
                _ => Poll::Ready(Err(io::ErrorKind::ConnectionRefused.into())),
            })
        })
        .await
    }

    fn with_socket<T>(
        &self,
        poll: impl FnOnce(&mut tcp::Socket<'static>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let mut state = self.stack.state();
        if self.stack.closed.is_cancelled() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        poll(state.sockets.get_mut(self.handle))
    }
}

impl Drop for Tcp {
    fn drop(&mut self) {
        let mut state = self.stack.state();
        let socket = state.sockets.get_mut::<tcp::Socket>(self.handle);
        if matches!(
            socket.state(),
            tcp::State::Listen | tcp::State::SynSent | tcp::State::SynReceived
        ) {
            socket.abort();
        } else {
            socket.close();
        }
        if let Some(flow) = state.tcp.get_mut(&self.handle) {
            flow.closed = Some(Instant::now());
        }
        self.stack.update.notify_one();
    }
}

impl AsyncRead for Tcp {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        self.with_socket(
            |socket| match socket.recv_slice(output.initialize_unfilled()) {
                Ok(size) if size != 0 => {
                    output.advance(size);
                    self.stack.update.notify_one();
                    Poll::Ready(Ok(()))
                }
                Ok(_) => {
                    socket.register_recv_waker(cx.waker());
                    Poll::Pending
                }
                Err(tcp::RecvError::Finished) => Poll::Ready(Ok(())),
                Err(error) => Poll::Ready(Err(io::Error::other(error))),
            },
        )
    }
}

impl AsyncWrite for Tcp {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.with_socket(|socket| match socket.send_slice(input) {
            Ok(0) => {
                socket.register_send_waker(cx.waker());
                Poll::Pending
            }
            Ok(size) => {
                self.stack.update.notify_one();
                Poll::Ready(Ok(size))
            }
            Err(error) => Poll::Ready(Err(io::Error::other(error))),
        })
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.with_socket(|socket| {
            socket.close();
            self.stack.update.notify_one();
            Poll::Ready(Ok(()))
        })
    }
}

pub(super) struct Udp {
    stack: Arc<Stack>,
    handle: SocketHandle,
}

impl Udp {
    fn with_socket<T>(
        &self,
        poll: impl FnOnce(&mut udp::Socket<'static>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let mut state = self.stack.state();
        if self.stack.closed.is_cancelled() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        poll(state.sockets.get_mut(self.handle))
    }

    pub async fn send(&self, target: SocketAddr, data: &[u8]) -> Result<()> {
        let header = if target.is_ipv4() { 28 } else { 48 };
        ensure!(
            data.len() <= MTU - header,
            "MASQUE UDP payload exceeds tunnel MTU"
        );
        poll_fn(|cx| {
            self.with_socket(|socket| {
                match socket.send_slice(data, IpEndpoint::new(target.ip().into(), target.port())) {
                    Ok(()) => {
                        self.stack.update.notify_one();
                        Poll::Ready(Ok(()))
                    }
                    Err(udp::SendError::BufferFull) => {
                        socket.register_send_waker(cx.waker());
                        Poll::Pending
                    }
                    Err(error) => Poll::Ready(Err(io::Error::other(error))),
                }
            })
        })
        .await?;
        Ok(())
    }

    pub async fn receive(&self) -> Result<(DatagramBuffer, SocketAddr)> {
        let (payload, peer) = poll_fn(|cx| {
            self.with_socket(|socket| match socket.recv() {
                Ok((data, meta)) => {
                    let source =
                        SocketAddr::new(IpAddr::from(meta.endpoint.addr), meta.endpoint.port);
                    Poll::Ready(Ok((DatagramBuffer::copy(data), source)))
                }
                Err(udp::RecvError::Exhausted) => {
                    socket.register_recv_waker(cx.waker());
                    Poll::Pending
                }
                Err(error) => Poll::Ready(Err(io::Error::other(error))),
            })
        })
        .await?;
        Ok((payload, peer))
    }
}

impl Drop for Udp {
    fn drop(&mut self) {
        let mut state = self.stack.state();
        state.udp.remove(&self.handle);
        state.sockets.remove(self.handle);
    }
}

pub(super) fn flush(
    output: &tokio::sync::mpsc::Sender<Capsule>,
    packets: Vec<Bytes>,
) -> Result<()> {
    for packet in packets {
        match output.try_send(Capsule::Packet(packet)) {
            Ok(()) | Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {}
            Err(error) => return Err(error).context("MASQUE tunnel closed"),
        }
    }
    Ok(())
}
