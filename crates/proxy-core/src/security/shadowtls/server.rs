use super::{
    APPLICATION, HANDSHAKE, SID_END, Secret, TAG,
    record::{HEADER, Record, header},
    stream::Tunnel,
};
use crate::{network::outbound::tcp_authority, transport::Incoming};
use anyhow::{Context, Result, ensure};
use aws_lc_rs::constant_time::verify_slices_are_equal;
use proxy_config::Security;
use std::{path::Path, sync::Arc};
use tokio::{io::AsyncWriteExt, net::TcpStream};

pub(crate) struct Server {
    target: String,
    secret: Secret,
    strict: bool,
}

impl Server {
    pub(crate) fn from_security(security: &Security, base: &Path) -> Result<Option<Arc<Self>>> {
        let Security::ShadowTls {
            password,
            handshake_server,
            strict,
            server_name,
            ca_file,
            ..
        } = security
        else {
            return Ok(None);
        };
        ensure!(
            server_name.is_none() && ca_file.is_none(),
            "ShadowTLS server_name and ca_file apply to outbounds"
        );
        let target = handshake_server
            .as_ref()
            .context("ShadowTLS requires handshake_server")?;
        let addr: http::uri::Authority = target
            .parse()
            .context("invalid ShadowTLS handshake_server")?;
        ensure!(
            !addr.host().is_empty()
                && !target.contains('@')
                && addr.port_u16().is_some_and(|p| p != 0),
            "ShadowTLS handshake_server requires host:port"
        );
        Ok(Some(Arc::new(Self {
            target: target.clone(),
            secret: Secret::new(password, base)?,
            strict: strict.unwrap_or(true),
        })))
    }

    fn authenticated(&self, data: &[u8]) -> bool {
        let hello = &data[HEADER..];
        data[0] == HANDSHAKE
            && hello.len() >= SID_END
            && hello[0] == 1
            && hello[38] == 32
            && verify_slices_are_equal(
                &hello[SID_END - TAG..SID_END],
                &self.secret.signature(hello),
            )
            .is_ok()
    }

    pub(crate) async fn accept(&self, mut socket: TcpStream) -> Result<Incoming> {
        let mut up = Record::default();
        up.read(&mut socket).await?;
        if !self.authenticated(&up.bytes) {
            return Ok(Incoming::Fallback(
                Box::new(socket),
                self.target.clone(),
                anyhow::anyhow!("ShadowTLS authentication failed"),
                up.bytes,
            ));
        }
        let mut target = tcp_authority(&self.target).await?;
        target.set_nodelay(true)?;
        target.write_all(&up.bytes).await?;
        let mut down = Record::default();
        down.read(&mut target).await?;
        let mut session = self.secret.session(down.server_random()?);
        ensure!(
            !self.strict || down.tls13(),
            "strict ShadowTLS requires a TLS 1.3 handshake server"
        );
        socket.write_all(&down.bytes).await?;
        let mut wrapped = Vec::new();
        loop {
            tokio::select! {
                result = up.read(&mut socket) => {
                    result?;
                    if up.bytes[0] == APPLICATION && session.client.verify(&up.bytes[HEADER..], true) {
                        return Ok(Incoming::One(Tunnel::server(socket, session, up)));
                    }
                    target.write_all(&up.bytes).await?;
                }
                result = down.read(&mut target) => {
                    result?;
                    if down.bytes[0] != APPLICATION {
                        socket.write_all(&down.bytes).await?;
                        continue;
                    }
                    let payload = &mut down.bytes[HEADER..];
                    session.transform(payload);
                    wrapped.clear();
                    wrapped.extend(header(payload.len()+TAG));
                    wrapped.extend(session.handshake.sign(payload, false));
                    wrapped.extend_from_slice(payload);
                    socket.write_all(&wrapped).await?;
                }
            }
        }
    }
}
