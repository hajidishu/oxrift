mod udp_socket;

use std::{collections::HashMap, future::poll_fn, net::SocketAddr, sync::Arc};

use anyhow::{Context as _, Result, bail, ensure};
use shadowsocks::{
    config::{ServerAddr, ServerConfig, ServerType, ServerUser, ServerUserManager},
    context::{Context, SharedContext},
    crypto::CipherKind,
    relay::{
        Address,
        tcprelay::{ProxyClientStream, ProxyServerStream},
        udprelay::{ProxySocket, options::UdpSocketControlData, proxy_socket::UdpSocketType},
    },
};
use tokio::{
    io::{AsyncWriteExt, ReadBuf},
    net::TcpStream,
};
use udp_socket::SharedSocket;
use uuid::Uuid;

use crate::{
    Stream,
    dns::NodeResolver,
    protocol::{
        Destination,
        address::Host,
        datagram::{DatagramBuffer, with_receive_buffer},
    },
};

#[derive(Clone)]
pub struct Server {
    context: SharedContext,
    config: Arc<ServerConfig>,
    users: Arc<HashMap<Vec<u8>, Uuid>>,
    multi_user: bool,
}

pub struct Client {
    resolver: NodeResolver,
    context: SharedContext,
    config: ServerConfig,
}

pub struct UdpClient {
    socket: ProxySocket<shadowsocks::net::UdpSocket>,
    control: UdpSocketControlData,
    replay: HashMap<u64, PacketWindow>,
}

#[derive(Default)]
pub struct PacketWindow {
    last: u64,
    seen: u128,
}

impl PacketWindow {
    pub fn accept(&mut self, id: u64) -> bool {
        if id > self.last {
            let delta = id - self.last;
            self.seen = if delta >= 128 { 0 } else { self.seen << delta };
            self.last = id;
        }
        let offset = self.last - id;
        if offset >= 128 || self.seen & 1u128 << offset != 0 {
            return false;
        }
        self.seen |= 1u128 << offset;
        true
    }
}

pub struct UdpServer {
    socket: SharedSocket,
    proxy: ProxySocket<SharedSocket>,
    server: Server,
}

pub struct ServerDatagram {
    pub len: usize,
    pub peer: SocketAddr,
    pub destination: Destination,
    pub user: Option<Uuid>,
    control: Option<UdpSocketControlData>,
}

impl ServerDatagram {
    pub fn packet_id(&self) -> Option<u64> {
        self.control.as_ref().map(|control| control.packet_id)
    }
    pub fn client_session_id(&self) -> u64 {
        self.control
            .as_ref()
            .map_or(0, |control| control.client_session_id)
    }
}

impl Server {
    pub async fn bind_udp(&self, address: SocketAddr) -> Result<UdpServer> {
        Ok(UdpServer::new(
            SharedSocket::bind(address).await?,
            self.clone(),
        ))
    }

    pub fn new(
        listen: SocketAddr,
        cipher: &str,
        password: String,
        user_keys: Option<Vec<(Uuid, String)>>,
    ) -> Result<Self> {
        let method = cipher_kind(cipher)?;
        let mut config = ServerConfig::new(listen, password, method)
            .map_err(|_| anyhow::anyhow!("invalid Shadowsocks server credentials"))?;
        let mut users = HashMap::new();
        let multi_user = user_keys.is_some();
        if let Some(user_keys) = user_keys {
            ensure!(
                matches!(
                    method,
                    CipherKind::AEAD2022_BLAKE3_AES_128_GCM
                        | CipherKind::AEAD2022_BLAKE3_AES_256_GCM
                ),
                "Shadowsocks user_set requires an AEAD-2022 AES cipher"
            );
            users.reserve(user_keys.len());
            let mut manager = ServerUserManager::new();
            for (uid, value) in user_keys {
                let user = ServerUser::with_encoded_key(uid.to_string(), &value)
                    .map_err(|_| anyhow::anyhow!("invalid Shadowsocks user key"))?;
                ensure!(
                    user.key().len() == config.key().len(),
                    "Shadowsocks user key length differs from cipher key length"
                );
                ensure!(
                    users.insert(user.key().to_vec(), uid).is_none(),
                    "duplicate Shadowsocks user key"
                );
                manager.add_user(user);
            }
            config.set_user_manager(manager);
        }
        Ok(Self {
            context: Context::new_shared(ServerType::Server),
            config: Arc::new(config),
            users: Arc::new(users),
            multi_user,
        })
    }

    pub async fn accept(&self, stream: Stream) -> Result<(Stream, Destination, Option<Uuid>)> {
        let mut stream = ProxyServerStream::from_stream_with_user_manager(
            self.context.clone(),
            stream,
            self.config.method(),
            self.config.key(),
            self.config.clone_user_manager(),
        );
        let target = stream.handshake().await?;
        let uid = stream
            .user_key()
            .and_then(|key| self.users.get(key))
            .copied();
        ensure!(
            !self.multi_user || uid.is_some(),
            "missing Shadowsocks authenticated user"
        );
        Ok((Box::new(stream), from_address(target), uid))
    }
}

impl UdpServer {
    fn new(socket: SharedSocket, server: Server) -> Self {
        let proxy = ProxySocket::from_socket(
            UdpSocketType::Server,
            server.context.clone(),
            &server.config,
            socket.clone(),
        );
        Self {
            socket,
            proxy,
            server,
        }
    }

    pub fn updated(&self, server: &Server) -> Self {
        Self::new(self.socket.clone(), server.clone())
    }

    pub async fn recv(&self, output: &mut [u8]) -> Result<ServerDatagram> {
        let (len, peer, target, _, control) = self.proxy.recv_from_with_ctrl(output).await?;
        let uid = control
            .as_ref()
            .and_then(|control| control.user.as_ref())
            .and_then(|user| self.server.users.get(user.key()))
            .copied();
        ensure!(
            !self.server.multi_user || uid.is_some(),
            "missing Shadowsocks authenticated user"
        );
        Ok(ServerDatagram {
            len,
            peer,
            destination: from_address(target),
            user: uid,
            control,
        })
    }

    pub fn reply_control(&self, packet: &ServerDatagram) -> Result<UdpSocketControlData> {
        let mut control = packet.control.clone().unwrap_or_default();
        control.server_session_id = random_session()?;
        control.packet_id = 0;
        Ok(control)
    }

    pub async fn reply(
        &self,
        packet: &ServerDatagram,
        control: &UdpSocketControlData,
        payload: &[u8],
    ) -> Result<()> {
        self.proxy
            .send_to_with_ctrl(
                packet.peer,
                &to_address(&packet.destination),
                control,
                payload,
            )
            .await?;
        Ok(())
    }
}

impl Client {
    pub(crate) fn new(
        server: &str,
        port: u16,
        cipher: &str,
        password: String,
        resolver: NodeResolver,
    ) -> Result<Self> {
        let method = cipher_kind(cipher)?;
        ensure!(
            port > 0 && !server.is_empty(),
            "invalid Shadowsocks server address"
        );
        let addr = server.parse().map_or_else(
            |_| ServerAddr::DomainName(server.to_owned(), port),
            |ip| ServerAddr::SocketAddr(SocketAddr::new(ip, port)),
        );
        let config = ServerConfig::new(addr, password, method)
            .map_err(|_| anyhow::anyhow!("invalid Shadowsocks client credentials"))?;
        Ok(Self {
            resolver,
            context: Context::new_shared(ServerType::Local),
            config,
        })
    }

    pub async fn connect(&self, target: &Destination) -> Result<Stream> {
        let socket = match self.config.addr() {
            ServerAddr::SocketAddr(addr) => TcpStream::connect(addr).await?,
            ServerAddr::DomainName(name, port) => self.resolver.tcp(name, *port).await?,
        };
        socket.set_nodelay(true)?;
        let address = to_address(target);
        let mut stream =
            ProxyClientStream::from_stream(self.context.clone(), socket, &self.config, address);
        // Sending an empty first write emits the address for protocols where the server speaks first.
        ensure!(
            stream.write(&[]).await? == 0,
            "invalid Shadowsocks header write length"
        );
        stream.flush().await?;
        Ok(Box::new(stream))
    }

    pub async fn udp(&self) -> Result<UdpClient> {
        let socket = if let ServerAddr::DomainName(name, port) = self.config.addr()
            && self.resolver.configured()
        {
            let address = self.resolver.udp_address(name, *port).await?;
            let mut config = self.config.clone();
            config.set_addr(address);
            ProxySocket::connect(self.context.clone(), &config).await?
        } else {
            ProxySocket::connect(self.context.clone(), &self.config).await?
        };
        let mut control = UdpSocketControlData::default();
        control.client_session_id = random_session()?;
        Ok(UdpClient {
            socket,
            control,
            replay: HashMap::new(),
        })
    }
}

impl UdpClient {
    pub async fn send(&mut self, target: &Destination, payload: &[u8]) -> Result<()> {
        self.control.packet_id = self
            .control
            .packet_id
            .checked_add(1)
            .context("UDP packet counter exhausted")?;
        self.socket
            .send_with_ctrl(&to_address(target), &self.control, payload)
            .await?;
        Ok(())
    }

    pub async fn receive(&mut self) -> Result<DatagramBuffer> {
        loop {
            let (packet, control) = poll_fn(|cx| {
                with_receive_buffer(|buffer| {
                    let mut read = ReadBuf::new(buffer);
                    self.socket
                        .poll_recv_with_ctrl(cx, &mut read)
                        .map(|result| {
                            result.map(|(size, _, _, control)| {
                                (DatagramBuffer::copy(&read.filled()[..size]), control)
                            })
                        })
                })
            })
            .await?;
            if let Some(control) = control {
                if control.client_session_id != self.control.client_session_id {
                    continue;
                }
                if !self.replay.contains_key(&control.server_session_id) && self.replay.len() == 8 {
                    continue;
                }
                if !self
                    .replay
                    .entry(control.server_session_id)
                    .or_default()
                    .accept(control.packet_id)
                {
                    continue;
                }
            }
            return Ok(packet);
        }
    }
}

fn random_session() -> Result<u64> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut id = [0; 8];
    SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| anyhow::anyhow!("UDP session randomness unavailable"))?;
    Ok(u64::from_be_bytes(id))
}

fn to_address(target: &Destination) -> Address {
    match &target.host {
        Host::Ip(ip) => Address::SocketAddress(SocketAddr::new(*ip, target.port)),
        Host::Domain(host) => Address::DomainNameAddress(host.clone(), target.port),
    }
}

fn cipher_kind(cipher: &str) -> Result<CipherKind> {
    match cipher {
        "aes-128-gcm"
        | "aes-256-gcm"
        | "chacha20-ietf-poly1305"
        | "2022-blake3-aes-128-gcm"
        | "2022-blake3-aes-256-gcm"
        | "2022-blake3-chacha20-poly1305" => cipher
            .parse()
            .ok()
            .context("configured Shadowsocks cipher is unavailable"),
        _ => bail!("unsupported Shadowsocks cipher"),
    }
}

fn from_address(address: Address) -> Destination {
    match address {
        Address::SocketAddress(addr) => Destination {
            host: Host::Ip(addr.ip()),
            port: addr.port(),
        },
        Address::DomainNameAddress(host, port) => Destination {
            host: Host::Domain(host),
            port,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::PacketWindow;

    #[test]
    fn datagram_window_accepts_reordering_and_rejects_replays() {
        let mut window = PacketWindow::default();
        assert!(window.accept(4));
        assert!(window.accept(2));
        assert!(!window.accept(4));
        assert!(!window.accept(2));
        assert!(window.accept(132));
        assert!(!window.accept(4));
        assert!(window.accept(5));
    }
}
