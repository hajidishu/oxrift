use super::{
    APPLICATION, HANDSHAKE, SID_END, Secret, Session, TAG,
    record::{HEADER, Record, header},
    stream::Tunnel,
};
use crate::Stream;
use anyhow::{Context, Result, ensure};
use proxy_config::Security;
use shaped_tls::{
    ClientConfig, ClientConnection, Error,
    client::{
        ClientHelloContext, ClientHelloCustomizer, ClientHelloPlan, FinalizesClientHello,
        Resumption,
    },
    crypto::aws_lc_rs,
    pki_types::ServerName,
    version::TLS13,
};
use std::{fmt, path::Path, sync::Arc};
use tokio::{io::AsyncWriteExt, net::TcpStream};

struct Signer(Arc<Secret>);
impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ShadowTLS signer")
    }
}
impl ClientHelloCustomizer for Signer {
    fn build_client_hello_plan(
        &self,
        _: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        Ok(Some(
            ClientHelloPlan::new().with_finalizer(Arc::new(Self(self.0.clone()))),
        ))
    }
}
impl FinalizesClientHello for Signer {
    fn finalize_client_hello(&self, message: &mut Vec<u8>) -> Result<(), Error> {
        if message.len() < SID_END || message[38] != 32 {
            return Err(Error::General(
                "ShadowTLS requires a 32-byte session ID".into(),
            ));
        }
        let tag = self.0.signature(message);
        message[SID_END - TAG..SID_END].copy_from_slice(&tag);
        Ok(())
    }
}

pub(crate) struct Client {
    name: ServerName<'static>,
    tls: Arc<ClientConfig>,
    secret: Arc<Secret>,
}

impl Client {
    pub(crate) fn from_security(security: &Security, base: &Path) -> Result<Option<Self>> {
        let Security::ShadowTls {
            password,
            server_name,
            ca_file,
            handshake_server,
            strict,
            ..
        } = security
        else {
            return Ok(None);
        };
        ensure!(
            handshake_server.is_none() && strict.is_none(),
            "ShadowTLS handshake_server and strict apply to inbounds"
        );
        let name = ServerName::try_from(
            server_name
                .clone()
                .context("ShadowTLS requires server_name")?,
        )?;
        ensure!(
            matches!(name, ServerName::DnsName(_)),
            "ShadowTLS server_name must be a DNS name"
        );
        let secret = Arc::new(Secret::new(password, base)?);
        let builder = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&TLS13])?;
        let (mut tls, _) = super::super::tls::shaped_client_config_with_ids(
            builder,
            ca_file.as_deref(),
            None,
            base,
            false,
        )?;
        tls.resumption = Resumption::disabled();
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        tls.client_hello_customizer = Some(Arc::new(Signer(secret.clone())));
        Ok(Some(Self {
            name,
            tls: Arc::new(tls),
            secret,
        }))
    }

    pub(crate) async fn connect(&self, mut socket: TcpStream) -> Result<Stream> {
        let mut tls = ClientConnection::new(self.tls.clone(), self.name.clone())?;
        let mut record = Record::default();
        let mut session: Option<Session> = None;
        let mut output = Vec::new();
        let mut authenticated = false;
        loop {
            output.clear();
            while tls.wants_write() {
                tls.write_tls(&mut output)?;
            }
            socket.write_all(&output).await?;
            if !tls.is_handshaking() {
                break;
            }
            record.read(&mut socket).await?;
            let start = match record.bytes[0] {
                HANDSHAKE => {
                    session = Some(self.secret.session(record.server_random()?));
                    0
                }
                APPLICATION => {
                    let state = session.as_mut().context("missing ShadowTLS ServerHello")?;
                    ensure!(
                        state.handshake.verify(&record.bytes[HEADER..], false),
                        "ShadowTLS handshake authentication failed"
                    );
                    authenticated = true;
                    let data = &mut record.bytes[HEADER + TAG..];
                    state.transform(data);
                    let new_header = header(data.len());
                    record.bytes[TAG..TAG + HEADER].copy_from_slice(&new_header);
                    TAG
                }
                _ => 0,
            };
            let mut input = &record.bytes[start..];
            while !input.is_empty() {
                ensure!(
                    tls.read_tls(&mut input)? > 0,
                    "incomplete ShadowTLS handshake"
                );
                tls.process_new_packets()?;
            }
        }
        ensure!(authenticated, "unauthenticated ShadowTLS handshake");
        Ok(Tunnel::client(
            socket,
            session.context("missing ShadowTLS session")?,
        ))
    }
}
