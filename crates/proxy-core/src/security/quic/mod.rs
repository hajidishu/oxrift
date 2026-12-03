mod hello;
mod keys;
mod kx;

use std::{any::Any, io::Cursor, path::Path, sync::Arc};

use anyhow::Result;
use proxy_config::{CertificatePin, Fingerprint};
use quinn_proto::{
    ConnectError, ConnectionId, Side, TransportError, TransportErrorCode,
    crypto::{self, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey},
    transport_parameters::TransportParameters,
};
use shaped_tls::{ClientConfig, crypto::aws_lc_rs, quic as tls_quic, version::TLS13};

use super::tls;

pub(crate) fn client_config(
    fingerprint: Fingerprint,
    ca_file: Option<&Path>,
    pin: Option<CertificatePin>,
    base: &Path,
    alpn: Vec<Vec<u8>>,
    naive: bool,
) -> Result<Arc<dyn crypto::ClientConfig>> {
    let mut provider = aws_lc_rs::default_provider();
    if fingerprint == Fingerprint::Firefox {
        provider.kx_groups.push(&kx::P521);
    }
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&TLS13])?;
    let naive_chrome = naive && fingerprint == Fingerprint::Chrome;
    let (mut tls, anchor_ids) =
        tls::shaped_client_config_with_ids(builder, ca_file, pin, base, naive_chrome)?;
    tls.alpn_protocols = alpn;
    hello::configure(&mut tls, fingerprint);
    tls.client_hello_customizer = Some(if naive_chrome {
        Arc::new(hello::NaiveChromeHello(anchor_ids))
    } else {
        Arc::new(hello::BrowserHello(fingerprint))
    });
    Ok(Arc::new(Client { tls: Arc::new(tls) }))
}

struct Client {
    tls: Arc<ClientConfig>,
}

struct Session {
    tls: tls_quic::Connection,
    announced: bool,
    next: Option<tls_quic::Secrets>,
}

impl crypto::ClientConfig for Client {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        if version != 1 {
            return Err(ConnectError::UnsupportedVersion);
        }
        let name = shaped_tls::pki_types::ServerName::try_from(server_name.to_owned())
            .map_err(|_| ConnectError::InvalidServerName(server_name.to_owned()))?;
        let mut encoded = Vec::new();
        params.write(&mut encoded);
        let tls =
            tls_quic::ClientConnection::new(self.tls.clone(), tls_quic::Version::V1, name, encoded)
                .map_err(|_| ConnectError::NoDefaultClientConfig)?;
        Ok(Box::new(Session {
            tls: tls_quic::Connection::Client(tls),
            announced: false,
            next: None,
        }))
    }
}

impl crypto::Session for Session {
    fn initial_keys(&self, cid: &ConnectionId, side: Side) -> Keys {
        keys::initial(cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.announced.then(|| {
            Box::new(crypto::rustls::HandshakeData {
                protocol: self.tls.alpn_protocol().map(Vec::from),
                server_name: None,
            }) as Box<dyn Any>
        })
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.tls
            .peer_certificates()
            .map(|certificates| Box::new(certificates.to_vec()) as Box<dyn Any>)
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        Some(false)
    }

    fn is_handshaking(&self) -> bool {
        self.tls.is_handshaking()
    }

    fn read_handshake(&mut self, input: &[u8]) -> Result<bool, TransportError> {
        self.tls.read_hs(input).map_err(|error| TransportError {
            code: self
                .tls
                .alert()
                .map_or(TransportErrorCode::PROTOCOL_VIOLATION, |alert| {
                    TransportErrorCode::crypto(alert.into())
                }),
            frame: None,
            reason: error.to_string(),
        })?;
        let ready =
            !self.announced && (self.tls.alpn_protocol().is_some() || !self.is_handshaking());
        self.announced |= ready;
        Ok(ready)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        self.tls
            .quic_transport_parameters()
            .map(|params| TransportParameters::read(Side::Client, &mut Cursor::new(params)))
            .transpose()
            .map_err(Into::into)
    }

    fn write_handshake(&mut self, output: &mut Vec<u8>) -> Option<Keys> {
        match self.tls.write_hs(output)? {
            tls_quic::KeyChange::Handshake { keys } => Some(keys::traffic(keys)),
            tls_quic::KeyChange::OneRtt { keys, next } => {
                self.next = Some(next);
                Some(keys::traffic(keys))
            }
        }
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        Some(keys::packets(self.next.as_mut()?.next_packet_keys()))
    }

    fn is_valid_retry(&self, cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        keys::verify_retry(cid, header, payload)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.tls
            .export_keying_material(output, label, Some(context))
            .map(|_| ())
            .map_err(|_| ExportKeyingMaterialError)
    }
}
