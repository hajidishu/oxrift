use std::io::Cursor;

use anyhow::{Context, Result, bail, ensure};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};

use super::{Destination, Host, encode_command, read_reply};
use crate::{Stream, dns::NodeResolver, protocol::address::connect_udp_address};

pub struct Client {
    resolver: NodeResolver,
    server: String,
    port: u16,
    authentication: Option<Vec<u8>>,
}

impl Client {
    pub(crate) fn new(
        server: String,
        port: u16,
        credentials: Option<(String, String)>,
        resolver: NodeResolver,
    ) -> Result<Self> {
        ensure!(
            !server.is_empty() && port != 0,
            "SOCKS5 upstream host and port are required"
        );
        let authentication = credentials
            .map(|(username, password)| {
                ensure!(
                    (1..=255).contains(&username.len()) && (1..=255).contains(&password.len()),
                    "SOCKS5 username and password must each contain 1 to 255 bytes"
                );
                let mut request = Vec::with_capacity(3 + username.len() + password.len());
                request.extend([1, username.len() as u8]);
                request.extend_from_slice(username.as_bytes());
                request.push(password.len() as u8);
                request.extend_from_slice(password.as_bytes());
                Ok::<_, anyhow::Error>(request)
            })
            .transpose()?;
        Ok(Self {
            resolver,
            server,
            port,
            authentication,
        })
    }

    pub async fn connect(&self, destination: &Destination) -> Result<Stream> {
        let mut stream = self.control().await?;
        request(&mut stream, 1, destination).await?;
        Ok(Box::new(stream))
    }

    pub async fn udp(&self) -> Result<Datagrams> {
        let mut control = self.control().await?;
        let upstream = control.peer_addr()?;
        let address = Destination {
            host: Host::Ip(if upstream.is_ipv4() {
                std::net::Ipv4Addr::UNSPECIFIED.into()
            } else {
                std::net::Ipv6Addr::UNSPECIFIED.into()
            }),
            port: 0,
        };
        let mut relay = request(&mut control, 3, &address).await?;
        ensure!(
            relay.port > 0,
            "SOCKS5 upstream returned a zero UDP relay port"
        );
        if let Host::Ip(ip) = &mut relay.host
            && ip.is_unspecified()
        {
            *ip = upstream.ip();
        }
        let socket = match &relay.host {
            Host::Domain(host) => {
                connect_udp_address(self.resolver.udp_address(host, relay.port).await?).await?
            }
            Host::Ip(ip) => connect_udp_address(std::net::SocketAddr::new(*ip, relay.port)).await?,
        };
        Ok(Datagrams {
            socket,
            control,
            buffer: Vec::new(),
        })
    }

    async fn control(&self) -> Result<TcpStream> {
        let mut stream = self.resolver.tcp(&self.server, self.port).await?;
        stream.set_nodelay(true)?;
        // Offer exactly the configured method. Never fall back to no authentication.
        let method = if self.authentication.is_some() { 2 } else { 0 };
        stream.write_all(&[5, 1, method]).await?;
        let mut reply = [0; 2];
        stream.read_exact(&mut reply).await?;
        ensure!(
            reply == [5, method],
            "SOCKS5 upstream rejected the authentication method"
        );
        if let Some(authentication) = &self.authentication {
            stream.write_all(authentication).await?;
            stream.read_exact(&mut reply).await?;
            ensure!(reply == [1, 0], "SOCKS5 upstream rejected the credentials");
        }
        Ok(stream)
    }
}

async fn request(
    stream: &mut TcpStream,
    command: u8,
    destination: &Destination,
) -> Result<Destination> {
    stream
        .write_all(&encode_command(command, destination))
        .await?;
    read_reply(stream).await
}

pub struct Datagrams {
    socket: UdpSocket,
    control: TcpStream,
    buffer: Vec<u8>,
}

impl Datagrams {
    pub async fn send(&self, destination: &Destination, data: &[u8]) -> Result<()> {
        let mut packet = Vec::with_capacity(22 + data.len());
        packet.extend([0, 0, 0]);
        destination.write_socks(&mut packet);
        packet.extend_from_slice(data);
        self.socket.send(&packet).await?;
        Ok(())
    }

    pub async fn receive(&mut self) -> Result<Vec<u8>> {
        loop {
            tokio::select! {
                result = self.control.read_u8() => {
                    result.context("SOCKS5 UDP control connection closed")?;
                    bail!("SOCKS5 upstream sent unexpected control data");
                }
                result = self.socket.readable() => result?,
            }
            self.buffer.resize(65_536, 0);
            let size = match self.socket.try_recv(&mut self.buffer) {
                Ok(size) => size,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(error) => return Err(error.into()),
            };
            let bytes = &self.buffer[..size];
            // SOCKS5 allows independent datagrams and optional fragments. We only accept FRAG=0.
            if !bytes.starts_with(&[0, 0, 0]) {
                continue;
            }
            let mut input = Cursor::new(&bytes[3..]);
            if Destination::read_socks(&mut input).await.is_ok() {
                return Ok(bytes[3 + input.position() as usize..].to_vec());
            }
        }
    }
}
