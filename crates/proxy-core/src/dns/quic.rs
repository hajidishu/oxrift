mod socket;

use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use bytes::Bytes;
use hickory_proto::op::Message;
use http::Uri;
use quinn::{ClientConfig, Connection, Endpoint, TransportConfig};
use tokio::{
    sync::{Mutex, Semaphore},
    time::timeout,
};

use crate::{
    protocol::{Destination, address::Host, quic},
    security::tls,
};

use super::{doh3, doq, upstream::ProxyDial};

const MAX_IN_FLIGHT: usize = 64;
const CONNECT_TIMEOUT: Duration = Duration::from_millis(1400);

pub(super) enum Protocol {
    Doq,
    Doh3(Uri),
}

pub(super) struct Client {
    name: String,
    protocol: Protocol,
    carrier: Mutex<Option<Arc<Carrier>>>,
    requests: Semaphore,
}

struct Carrier {
    outbound: Option<usize>,
    address: SocketAddr,
    _endpoint: Endpoint,
    connection: Connection,
    http: Option<doh3::Session>,
}

impl Drop for Carrier {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"");
    }
}

impl Client {
    pub(super) fn new(name: String, protocol: Protocol) -> Self {
        Self {
            name,
            protocol,
            carrier: Mutex::new(None),
            requests: Semaphore::new(MAX_IN_FLIGHT),
        }
    }

    pub(super) fn is_doq(&self) -> bool {
        matches!(self.protocol, Protocol::Doq)
    }

    pub(super) async fn query(
        &self,
        addresses: &[SocketAddr],
        config: &ClientConfig,
        via: Option<&dyn ProxyDial>,
        packet: Vec<u8>,
    ) -> Result<(Message, u32)> {
        let _permit = self.requests.acquire().await?;
        let packet = Bytes::from(packet);
        let (carrier, reused) = self.carrier(addresses, config, via).await?;
        let result = self.exchange(&carrier, packet.clone()).await;
        if let Err(error) = &result {
            let goaway = matches!(
                error.downcast_ref::<h3::error::StreamError>(),
                Some(h3::error::StreamError::RemoteClosing)
            );
            if goaway {
                let mut cached = self.carrier.lock().await;
                if cached
                    .as_ref()
                    .is_some_and(|active| Arc::ptr_eq(active, &carrier))
                {
                    *cached = None;
                }
            }
            if reused
                && (goaway
                    || matches!(
                        carrier.connection.close_reason(),
                        Some(
                            quinn::ConnectionError::TimedOut
                                | quinn::ConnectionError::Reset
                                | quinn::ConnectionError::ApplicationClosed(_)
                        )
                    ))
            {
                let (replacement, _) = self.carrier(addresses, config, via).await?;
                return self.exchange(&replacement, packet).await;
            }
        }
        result
    }

    async fn exchange(&self, carrier: &Carrier, packet: Bytes) -> Result<(Message, u32)> {
        match &self.protocol {
            Protocol::Doq => Ok((doq::query(&carrier.connection, &packet).await?, 0)),
            Protocol::Doh3(uri) => {
                carrier
                    .http
                    .as_ref()
                    .expect("HTTP/3 session configured")
                    .query(uri, packet)
                    .await
            }
        }
    }

    async fn carrier(
        &self,
        addresses: &[SocketAddr],
        config: &ClientConfig,
        via: Option<&dyn ProxyDial>,
    ) -> Result<(Arc<Carrier>, bool)> {
        let mut cached = self.carrier.lock().await;
        // The resolver owns every dialer for the full lifetime of this cache.
        let outbound = via.map(|dial| std::ptr::from_ref(dial).cast::<()>().addr());
        if let Some(carrier) = &*cached
            && carrier.outbound == outbound
            && addresses.contains(&carrier.address)
            && carrier.connection.close_reason().is_none()
        {
            return Ok((carrier.clone(), true));
        }
        let mut last = None;
        for &address in addresses {
            let connect = timeout(CONNECT_TIMEOUT, async {
                let endpoint = dial(address, via).await?;
                let connection = endpoint
                    .connect_with(config.clone(), address, &self.name)?
                    .await?;
                let http = match self.protocol {
                    Protocol::Doq => None,
                    Protocol::Doh3(_) => Some(doh3::Session::new(&connection).await?),
                };
                Ok::<_, anyhow::Error>(Arc::new(Carrier {
                    outbound,
                    address,
                    _endpoint: endpoint,
                    connection,
                    http,
                }))
            })
            .await;
            match connect {
                Ok(Ok(carrier)) => {
                    *cached = Some(carrier.clone());
                    return Ok((carrier, false));
                }
                Ok(Err(error)) => last = Some(error),
                Err(error) => {
                    last = Some(anyhow::Error::from(error).context("DNS QUIC handshake timed out"))
                }
            }
        }
        Err(last.unwrap_or_else(|| anyhow::anyhow!("DNS QUIC upstream has no usable address")))
    }
}

pub(super) fn client_config(alpn: &[u8], max_uni_streams: u32) -> Result<ClientConfig> {
    let mut crypto = tls::client_config(None, None, Path::new("."))?;
    crypto.alpn_protocols = vec![alpn.to_vec()];
    let mut config = ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?,
    ));
    let mut transport = TransportConfig::default();
    transport
        .max_idle_timeout(Some(Duration::from_secs(30).try_into()?))
        .max_concurrent_bidi_streams(0u32.into())
        .max_concurrent_uni_streams(max_uni_streams.into())
        .stream_receive_window((128 * 1024u32).into())
        .receive_window((1024 * 1024u32).into())
        .send_window(1024 * 1024)
        .datagram_receive_buffer_size(None)
        .mtu_discovery_config(None);
    config.transport_config(Arc::new(transport));
    Ok(config)
}

async fn dial(address: SocketAddr, via: Option<&dyn ProxyDial>) -> Result<Endpoint> {
    let local = if address.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    };
    let Some(via) = via else {
        return quic::bind_client(local, address, None);
    };
    let target = Destination {
        host: Host::Ip(address.ip()),
        port: address.port(),
    };
    let link = via.udp(target.clone()).await?;
    let runtime = quinn::default_runtime().context("DNS QUIC requires a Tokio runtime")?;
    let mut config = quinn::EndpointConfig::default();
    config.max_udp_payload_size(socket::MAX_PACKET as u16)?;
    Ok(Endpoint::new_with_abstract_socket(
        config,
        None,
        socket::Socket::new(local, address, target, link),
        runtime,
    )?)
}
