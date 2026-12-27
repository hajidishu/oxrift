mod http;
mod stream;

use super::{
    Destination,
    address::connect_udp_address,
    datagram::{self, DatagramBuffer},
};
use crate::{Stream, dns::NodeResolver};
use anyhow::{Context, Result, ensure};
use proxy_config::{Outbound, Security, Transport};
use ssr_client_rs::{
    ObfsType, ProtocolType,
    crypto::cipher_env::CipherEnv,
    protocol::{self, Protocol, ServerInfo, auth_aes128::AuthAES128, auth_chain},
};
use std::{path::Path, sync::Arc};
use tokio::net::UdpSocket;
use zeroize::Zeroizing;

pub(crate) struct Client {
    server: String,
    port: u16,
    resolver: NodeResolver,
    cipher: Arc<CipherEnv>,
    protocol: ProtocolType,
    param: String,
    obfs: ObfsType,
    obfs_param: String,
}

impl Client {
    pub fn new(config: Outbound, base: &Path, resolver: NodeResolver) -> Result<Self> {
        ensure!(
            matches!(config.transport, Transport::Raw) && matches!(config.security, Security::None),
            "SSR uses native transport"
        );
        let server = config
            .server
            .filter(|s| !s.is_empty())
            .context("SSR requires server")?;
        let port = config
            .port
            .filter(|p| *p != 0)
            .context("SSR requires port")?;
        let opts = config.ssr.context("missing ssr settings")?;
        let protocol = ProtocolType::from_name(&opts.protocol)?;
        let obfs = ObfsType::from_name(&opts.obfs)?;
        let method = config.cipher.context("SSR requires cipher")?;
        let password = Zeroizing::new(
            config
                .password
                .context("SSR requires password")?
                .read(base)?,
        );
        ensure!(!password.is_empty(), "empty SSR password");
        let cipher = CipherEnv::new(&password, &method)?;
        cipher
            .create_encrypt_ctx()
            .context("unsupported SSR cipher")?;
        Ok(Self {
            server,
            port,
            resolver,
            cipher: Arc::new(cipher),
            protocol,
            param: opts.protocol_param,
            obfs,
            obfs_param: opts.obfs_param,
        })
    }

    fn codec(&self, iv: Vec<u8>, head_len: usize) -> Box<dyn Protocol> {
        let spec = ServerInfo {
            host: self.server.clone(),
            port: self.port,
            key: self.cipher.key().to_vec(),
            iv,
            head_len,
            extra_param: self.param.clone(),
            overhead: if self.protocol.name().starts_with("auth_chain_") {
                4
            } else {
                0
            },
            ..Default::default()
        };
        let mut codec: Box<dyn Protocol> = match self.protocol {
            ProtocolType::Origin => Box::new(protocol::origin::Origin),
            ProtocolType::VerifySimple => Box::new(protocol::verify_simple::VerifySimple::new()),
            ProtocolType::AuthSimple => Box::new(protocol::auth_simple::AuthSimple::new()),
            ProtocolType::AuthSHA1 => Box::new(protocol::auth_sha1::AuthSHA1::new(spec)),
            ProtocolType::AuthSHA1V2 => Box::new(protocol::auth_sha1_v2::AuthSHA1V2::new(spec)),
            ProtocolType::AuthSHA1V4 => Box::new(protocol::auth_sha1_v4::AuthSHA1V4::new(spec)),
            ProtocolType::AuthAES128MD5 => Box::new(AuthAES128::new_md5(spec)),
            ProtocolType::AuthAES128SHA1 => Box::new(AuthAES128::new_sha1(spec)),
            ProtocolType::AuthChainA => {
                Box::new(auth_chain::AuthChainA::new(spec, self.protocol.name()))
            }
            ProtocolType::AuthChainB => Box::new(auth_chain::AuthChainB::new(spec)),
            ProtocolType::AuthChainC => Box::new(auth_chain::AuthChainC::new(spec)),
            ProtocolType::AuthChainD => Box::new(auth_chain::AuthChainD::new(spec)),
            ProtocolType::AuthChainE => Box::new(auth_chain::AuthChainE::new(spec)),
            ProtocolType::AuthChainF => Box::new(auth_chain::AuthChainF::new(spec, &self.param)),
        };
        codec.init_user_key();
        codec
    }

    pub async fn connect(&self, target: &Destination) -> Result<Stream> {
        let socket = self.resolver.tcp(&self.server, self.port).await?;
        socket.set_nodelay(true)?;
        Box::pin(stream::open(self, socket, target)).await
    }

    pub async fn udp(&self) -> Result<Datagrams> {
        let endpoint = self.resolver.udp_address(&self.server, self.port).await?;
        Ok(Datagrams {
            socket: connect_udp_address(endpoint).await?,
            cipher: self.cipher.clone(),
            codec: self.codec(Vec::new(), 0),
        })
    }
}

pub struct Datagrams {
    socket: UdpSocket,
    cipher: Arc<CipherEnv>,
    codec: Box<dyn Protocol>,
}

impl Datagrams {
    pub async fn send(&mut self, target: &Destination, data: &[u8]) -> Result<()> {
        let mut packet = Vec::with_capacity(32 + data.len());
        target.write_socks(&mut packet);
        packet.extend_from_slice(data);
        let wire = self
            .cipher
            .encrypt_udp(&self.codec.udp_pre_encrypt(&packet)?)?;
        self.socket.send(&wire).await?;
        Ok(())
    }
    pub async fn receive(&mut self) -> Result<(DatagramBuffer, Destination)> {
        let wire = datagram::receive(&self.socket).await?;
        let raw = self.cipher.decrypt_udp(&wire)?;
        let decoded = self.codec.udp_post_decrypt(&raw)?;
        let mut body = &decoded[..];
        let source = Destination::read_socks(&mut body).await?;
        let skip = decoded.len() - body.len();
        let mut packet = DatagramBuffer::from(decoded);
        packet.advance(skip);
        Ok((packet, source))
    }
}
