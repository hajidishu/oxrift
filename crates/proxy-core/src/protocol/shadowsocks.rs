mod classic;
mod obfs;
mod server_udp;
mod udp_socket;

use std::{
    collections::HashMap,
    future::poll_fn,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

pub use server_udp::{ServerDatagram, UdpReply, UdpServer};

use anyhow::{Context as _, Result, bail, ensure};
use shadowsocks::{
    config::{
        ReplayAttackPolicy, ServerAddr, ServerConfig, ServerType, ServerUser, ServerUserManager,
    },
    context::{Context, SharedContext},
    crypto::CipherKind,
    relay::{
        Address,
        tcprelay::{ProxyClientStream, ProxyServerStream},
        udprelay::{ProxySocket, options::UdpSocketControlData, proxy_socket::UdpSocketType},
    },
};
use tokio::io::{AsyncWriteExt, ReadBuf};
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
    authentication: Authentication,
    obfs: Option<proxy_config::ObfsMode>,
}

#[derive(Clone)]
enum Authentication {
    Native(Arc<NativeServer>),
    Classic(Arc<classic::Accounts>),
}

struct NativeServer {
    config: ServerConfig,
    users: Option<HashMap<Vec<u8>, Uuid>>,
}

impl NativeServer {
    fn identify(&self, key: Option<&[u8]>) -> Result<Option<Uuid>> {
        self.users
            .as_ref()
            .map(|users| {
                key.and_then(|key| users.get(key))
                    .copied()
                    .context("missing Shadowsocks authenticated user")
            })
            .transpose()
    }
}

pub struct Client {
    resolver: NodeResolver,
    plugin: Option<obfs::Client>,
    shadow: Option<crate::security::shadowtls::Client>,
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

impl Server {
    pub async fn bind_udp(&self, address: SocketAddr) -> Result<UdpServer> {
        UdpServer::bind(address, self).await
    }

    pub fn new(
        listen: SocketAddr,
        cipher: &str,
        password: String,
        user_keys: Option<Vec<(Uuid, String)>>,
        obfs: Option<proxy_config::ObfsMode>,
    ) -> Result<Self> {
        let method = cipher_kind(cipher)?;
        let mut config = ServerConfig::new(listen, password, method)
            .map_err(|_| anyhow::anyhow!("invalid Shadowsocks server credentials"))?;
        let users = if let Some(user_keys) = user_keys {
            ensure!(
                matches!(
                    method,
                    CipherKind::AEAD2022_BLAKE3_AES_128_GCM
                        | CipherKind::AEAD2022_BLAKE3_AES_256_GCM
                ),
                "Shadowsocks user_set requires an AEAD-2022 AES cipher"
            );
            let mut users = HashMap::with_capacity(user_keys.len());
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
            Some(users)
        } else {
            None
        };
        Ok(Self {
            context: Context::new_shared(ServerType::Server),
            obfs,
            authentication: Authentication::Native(Arc::new(NativeServer { config, users })),
        })
    }

    pub fn classic(
        cipher: &str,
        users: impl IntoIterator<Item = (Uuid, String)>,
        previous: Option<&Self>,
        obfs: Option<proxy_config::ObfsMode>,
    ) -> Result<Self> {
        let method = cipher_kind(cipher)?;
        let accounts = classic::Accounts::new(method, users)?;
        let context = previous.filter(|server| {
            matches!(&server.authentication, Authentication::Classic(users) if users.method == method)
        }).map(|server| server.context.clone()).unwrap_or_else(|| {
            let mut context = Context::new(ServerType::Server);
            context.set_replay_attack_policy(ReplayAttackPolicy::Reject);
            Arc::new(context)
        });
        Ok(Self {
            context,
            obfs,
            authentication: Authentication::Classic(Arc::new(accounts)),
        })
    }

    pub async fn accept(
        &self,
        stream: Stream,
        source: IpAddr,
    ) -> Result<(Stream, Destination, Option<Uuid>)> {
        let stream = match self.obfs {
            Some(mode) => {
                let aead2022 = matches!(&self.authentication, Authentication::Native(s) if s.config.method().is_aead_2022());
                obfs::accept(stream, mode, aead2022).await?
            }
            None => stream,
        };
        match &self.authentication {
            Authentication::Classic(accounts) => {
                let (stream, address, user) = accounts
                    .accept(self.context.clone(), stream, source)
                    .await?;
                Ok((stream, from_address(address), Some(user)))
            }
            Authentication::Native(server) => {
                let mut stream = stream;
                if server.config.method().is_aead_2022() {
                    coalesce_shadow_header(&mut stream);
                }
                let mut stream = ProxyServerStream::from_stream_with_user_manager(
                    self.context.clone(),
                    stream,
                    server.config.method(),
                    server.config.key(),
                    server.config.clone_user_manager(),
                );
                let address = stream.handshake().await?;
                let user = server.identify(stream.user_key())?;
                Ok((Box::new(stream), from_address(address), user))
            }
        }
    }
}

fn coalesce_shadow_header(stream: &mut Stream) {
    if let Some(tunnel) = (&mut **stream as &mut dyn std::any::Any)
        .downcast_mut::<crate::security::shadowtls::Tunnel>()
    {
        tunnel.coalesce_first_read();
    }
}

impl Client {
    pub(crate) fn new(
        server: &str,
        port: u16,
        cipher: &str,
        password: String,
        resolver: NodeResolver,
        plugin: Option<proxy_config::ShadowsocksPlugin>,
        shadow: Option<crate::security::shadowtls::Client>,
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
            shadow,
            plugin: plugin
                .map(|plugin| obfs::Client::new(plugin, server, port))
                .transpose()?,
            context: Context::new_shared(ServerType::Local),
            config,
        })
    }

    pub async fn connect(&self, target: &Destination) -> Result<Stream> {
        let socket = match self.config.addr() {
            ServerAddr::SocketAddr(addr) => crate::network::outbound::tcp(*addr).await?,
            ServerAddr::DomainName(name, port) => self.resolver.tcp(name, *port).await?,
        };
        socket.set_nodelay(true)?;
        let address = to_address(target);
        let aead2022 = self.config.method().is_aead_2022();
        if aead2022 || self.plugin.is_some() || self.shadow.is_some() {
            let stream: Stream = match (&self.plugin, &self.shadow) {
                (Some(plugin), _) => plugin.wrap(socket, aead2022),
                (None, Some(shadow)) => Box::pin(shadow.connect(socket)).await?,
                _ => Box::new(socket),
            };
            if aead2022 {
                return self.start_2022(stream, address).await;
            }
            return self.start(stream, address).await;
        }
        self.start(socket, address).await
    }

    async fn start_2022(&self, mut socket: Stream, address: Address) -> Result<Stream> {
        use std::{any::Any, io::Cursor};
        coalesce_shadow_header(&mut socket);
        // With no application data SIP022 requires non-empty padding. The
        // library can choose zero. Stage only the first write so that an
        // invalid request never reaches the network, even with a plugin.
        let method = self.config.method();
        let unpadded = method.salt_len()
            + 16 * self.config.identity_keys().len()
            + 11
            + method.tag_len()
            + address.serialized_len()
            + 2
            + method.tag_len();
        for _ in 0..4 {
            let stage: Stream = Box::new(Cursor::new(Vec::<u8>::new()));
            let mut stream = ProxyClientStream::from_stream(
                self.context.clone(),
                stage,
                &self.config,
                address.clone(),
            );
            ensure!(
                stream.write(&[]).await? == 0,
                "invalid Shadowsocks header write length"
            );
            let packet = (&mut **stream.get_mut() as &mut dyn Any)
                .downcast_mut::<Cursor<Vec<u8>>>()
                .context("unexpected Shadowsocks header buffer")?
                .get_ref();
            if packet.len() <= unpadded {
                continue;
            }
            socket.write_all(packet).await?;
            socket.flush().await?;
            *stream.get_mut() = socket;
            return Ok(Box::new(stream));
        }
        bail!("failed to generate a padded Shadowsocks 2022 request")
    }

    async fn start(
        &self,
        socket: impl crate::transport::ProxyIo,
        address: Address,
    ) -> Result<Stream> {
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
        let address = match self.config.addr() {
            ServerAddr::SocketAddr(address) => *address,
            ServerAddr::DomainName(name, port) => self.resolver.udp_address(name, *port).await?,
        };
        let socket = super::address::connect_udp_address(address).await?;
        let socket = ProxySocket::from_socket(
            UdpSocketType::Client,
            self.context.clone(),
            &self.config,
            socket.into(),
        );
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

    pub async fn receive(&mut self) -> Result<(DatagramBuffer, Destination)> {
        loop {
            let (packet, source, control) = poll_fn(|cx| {
                with_receive_buffer(|buffer| {
                    let mut read = ReadBuf::new(buffer);
                    self.socket
                        .poll_recv_with_ctrl(cx, &mut read)
                        .map(|result| {
                            result.map(|(size, source, _, control)| {
                                (
                                    DatagramBuffer::copy(&read.filled()[..size]),
                                    from_address(source),
                                    control,
                                )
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
            return Ok((packet, source));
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
