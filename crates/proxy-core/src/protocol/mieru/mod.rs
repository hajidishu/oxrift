mod auth;
mod frame;
mod packet;
mod tcp;
pub mod udp;

use std::{net::Ipv4Addr, sync::Arc};

use anyhow::{Result, ensure};
use proxy_config::{MieruNetwork, MieruSettings};
use tokio::net::TcpStream;

use super::{Destination, address::Host, socks5};
use crate::Stream;

pub use auth::{Account, Accounts};
pub use packet::{AcceptedPacket, serve as serve_packets};
pub use tcp::Accepted;

pub struct Client {
    server: String,
    port: u16,
    account: Arc<Account>,
    network: MieruNetwork,
    mtu: u16,
}

impl Client {
    pub fn new(
        server: String,
        port: u16,
        account: Account,
        settings: MieruSettings,
    ) -> Result<Self> {
        ensure!(
            !server.is_empty() && port > 0,
            "Mieru server and port are required"
        );
        Ok(Self {
            server,
            port,
            account: Arc::new(account),
            network: settings.network,
            mtu: mtu(settings)?,
        })
    }

    pub async fn connect(&self, destination: &Destination) -> Result<Stream> {
        self.open(1, destination).await
    }

    pub async fn udp(&self) -> Result<udp::Datagrams> {
        let any = Destination {
            host: Host::Ip(Ipv4Addr::UNSPECIFIED.into()),
            port: 0,
        };
        Ok(udp::Datagrams::new(self.open(3, &any).await?))
    }

    async fn open(&self, command: u8, destination: &Destination) -> Result<Stream> {
        let request = socks5::encode_command(command, destination);
        let mut stream = match self.network {
            MieruNetwork::Udp => {
                packet::connect(
                    &self.server,
                    self.port,
                    self.account.clone(),
                    request,
                    self.mtu,
                )
                .await?
            }
            MieruNetwork::Tcp => {
                let socket = TcpStream::connect((self.server.as_str(), self.port)).await?;
                socket.set_nodelay(true)?;
                tcp::connect(Box::new(socket), self.account.clone(), request).await?
            }
        };
        socks5::read_reply(&mut stream).await?;
        Ok(stream)
    }
}

pub fn mtu(settings: MieruSettings) -> Result<u16> {
    let mtu = settings.mtu.unwrap_or(1400);
    ensure!(
        (1280..=1500).contains(&mtu),
        "Mieru mtu must be between 1280 and 1500"
    );
    Ok(mtu)
}
