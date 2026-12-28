use std::{path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use proxy_config::{Outbound, Security, Transport};
use russh::{
    client,
    keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate},
};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::{
    Stream,
    dns::NodeResolver,
    network::source,
    protocol::{Destination, address::Host},
};

struct HostKey(Arc<PublicKey>);

impl client::Handler for HostKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(
            matches!(key, PublicKeyOrCertificate::PublicKey {key, ..} if key.key_data() == self.0.key_data()),
        )
    }
}

enum Login {
    Password(Zeroizing<String>),
    Key(Arc<PrivateKey>),
}

type Session = Arc<client::Handle<HostKey>>;
type Slot = Arc<Mutex<Option<Session>>>;

pub(crate) struct Client {
    server: String,
    port: u16,
    username: String,
    host_key: Arc<PublicKey>,
    login: Login,
    resolver: NodeResolver,
    sessions: Mutex<source::Cache<Slot>>,
}

impl Client {
    pub fn new(config: Outbound, base: &Path, resolver: NodeResolver) -> Result<Self> {
        ensure!(
            matches!(config.transport, Transport::Raw) && matches!(config.security, Security::None),
            "SSH uses native TCP and SSH encryption"
        );
        let server = config
            .server
            .filter(|s| !s.trim().is_empty())
            .context("SSH requires server")?;
        let port = config.port.unwrap_or(22);
        ensure!(port != 0, "invalid SSH port");
        let username = config
            .username
            .filter(|s| !s.is_empty())
            .context("SSH requires username")?;
        let options = config.ssh.context("SSH requires ssh.host_key")?;
        let host_key =
            PublicKey::from_openssh(options.host_key.trim()).context("invalid ssh.host_key")?;
        let login = match (
            config.password,
            options.private_key,
            options.private_key_passphrase,
        ) {
            (Some(password), None, None) => {
                let value = Zeroizing::new(password.read(base)?);
                ensure!(!value.is_empty(), "empty SSH password");
                Login::Password(value)
            }
            (None, Some(key), pass) => {
                let pem = Zeroizing::new(key.read(base)?);
                let pass = pass.map(|p| p.read(base).map(Zeroizing::new)).transpose()?;
                let key = russh::keys::decode_secret_key(&pem, pass.as_ref().map(|s| s.as_str()))
                    .context("cannot decode ssh.private_key")?;
                Login::Key(Arc::new(key))
            }
            _ => bail!("set either password or ssh.private_key; passphrase requires a private key"),
        };
        Ok(Self {
            server,
            port,
            username,
            host_key: Arc::new(host_key),
            login,
            resolver,
            sessions: Mutex::new(source::Cache::new()),
        })
    }

    async fn session(&self) -> Result<Session> {
        let source = source::current();
        // Coalesce dials for one source without blocking unrelated source addresses.
        let slot = {
            let mut sessions = self.sessions.lock().await;
            if let Some(slot) = sessions.get(&source) {
                slot.clone()
            } else {
                let slot = Slot::default();
                sessions.put(source, slot.clone());
                slot
            }
        };
        let mut cached = slot.lock().await;
        if let Some(session) = cached.as_ref().filter(|s| !s.is_closed()) {
            return Ok(session.clone());
        }
        let socket = self.resolver.tcp(&self.server, self.port).await?;
        socket.set_nodelay(true)?;
        let mut config = client::Config::default();
        config.keepalive_interval = Some(Duration::from_secs(30));
        config.keepalive_max = 3;
        let mut handle =
            client::connect_stream(Arc::new(config), socket, HostKey(self.host_key.clone()))
                .await?;
        let auth = match &self.login {
            Login::Password(password) => {
                handle
                    .authenticate_password(&self.username, password.as_str())
                    .await?
            }
            Login::Key(key) => {
                let hash = handle.best_supported_rsa_hash().await?.flatten();
                handle
                    .authenticate_publickey(
                        &self.username,
                        PrivateKeyWithHashAlg::new(key.clone(), hash),
                    )
                    .await?
            }
        };
        ensure!(auth.success(), "SSH authentication failed");
        let session = Arc::new(handle);
        *cached = Some(session.clone());
        Ok(session)
    }

    pub async fn connect(&self, target: &Destination) -> Result<Stream> {
        let session = Box::pin(self.session()).await?;
        let host = match &target.host {
            Host::Domain(name) => name.clone(),
            Host::Ip(ip) => ip.to_string(),
        };
        let channel = session
            .channel_open_direct_tcpip(host, u32::from(target.port), "127.0.0.1", 0)
            .await?;
        Ok(Box::new(channel.into_stream()))
    }
}
