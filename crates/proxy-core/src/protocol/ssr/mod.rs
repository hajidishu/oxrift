//! Native ShadowsocksR protocol codecs shared by both directions.
mod aead;
mod auth;
mod chain;
mod crypto;
mod http;
mod legacy;
mod stream;
mod ticket;
mod udp;

use super::Destination;
use crate::{Stream, dns::NodeResolver};
use anyhow::{Context, Result, bail, ensure};
use crypto::{Cipher, Hash};
use lru::LruCache;
use proxy_config::{Outbound, Security, ShadowsocksR, Transport};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    num::NonZeroUsize,
    path::Path,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
pub use udp::Datagrams;
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Obfs {
    Plain,
    Get,
    Post,
    Mix,
    Ticket,
    FastTicket,
}
impl Obfs {
    fn http(self) -> bool {
        matches!(self, Self::Get | Self::Post | Self::Mix)
    }
    fn ticket(self) -> bool {
        matches!(self, Self::Ticket | Self::FastTicket)
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Origin,
    Sha1V4,
    Aes(Hash),
    Chain(chain::Variant),
    Legacy(legacy::Format),
}
struct Settings {
    cipher: Cipher,
    kind: Kind,
    salt: String,
    uid: Option<u32>,
    user: Zeroizing<Vec<u8>>,
    obfs: Obfs,
    host: String,
    replay: Option<Mutex<LruCache<[u8; 16], ()>>>,
}

impl Settings {
    fn new(opts: ShadowsocksR, method: &str, password: String, server: bool) -> Result<Arc<Self>> {
        let cipher = Cipher::new(method, &Zeroizing::new(password))?;
        let kind = match opts.protocol.as_str() {
            "origin" => Kind::Origin,
            "auth_sha1_v4" => Kind::Sha1V4,
            "auth_aes128_md5" => Kind::Aes(Hash::Md5),
            "auth_aes128_sha1" => Kind::Aes(Hash::Sha1),
            "auth_chain_a" => Kind::Chain(chain::Variant::A),
            "auth_chain_b" => Kind::Chain(chain::Variant::B),
            "auth_chain_c" => Kind::Chain(chain::Variant::C),
            "auth_chain_d" => Kind::Chain(chain::Variant::D),
            "auth_chain_e" => Kind::Chain(chain::Variant::E),
            "auth_chain_f" => Kind::Chain(chain::Variant::F),
            "auth_simple" => Kind::Legacy(legacy::Format::Simple),
            "verify_simple" => Kind::Legacy(legacy::Format::Verify),
            "auth_sha1" => Kind::Legacy(legacy::Format::Sha1),
            "auth_sha1_v2" => Kind::Legacy(legacy::Format::Sha1V2),
            _ => bail!("unsupported ssr.protocol"),
        };
        ensure!(
            method != "none" || matches!(kind, Kind::Chain(_)),
            "SSR cipher none requires auth_chain"
        );
        let obfs = match opts.obfs.as_str() {
            "plain" => Obfs::Plain,
            "http_simple" => Obfs::Get,
            "http_post" => Obfs::Post,
            "http_mix" => Obfs::Mix,
            "tls1.2_ticket_auth" => Obfs::Ticket,
            "tls1.2_ticket_fastauth" => Obfs::FastTicket,
            _ => bail!("unsupported ssr.obfs"),
        };
        ensure!(
            opts.obfs_param.len() <= 2048 && !opts.obfs_param.chars().any(char::is_control),
            "invalid ssr.obfs_param"
        );
        let (uid, user) = if opts.protocol_param.is_empty() {
            (None, cipher.key.to_vec())
        } else {
            let (number, value) = opts
                .protocol_param
                .split_once(':')
                .context("ssr.protocol_param expects id:key")?;
            ensure!(!value.is_empty(), "SSR user key is empty");
            let key = match kind {
                Kind::Aes(h) => h.digest(value.as_bytes()),
                Kind::Chain(_) => value.as_bytes().to_vec(),
                _ => bail!("SSR user key requires auth_aes128 or auth_chain"),
            };
            (Some(number.parse::<u32>()?), key)
        };
        Ok(Arc::new(Self {
            cipher,
            kind,
            salt: opts.protocol,
            uid,
            user: Zeroizing::new(user),
            obfs,
            host: opts.obfs_param,
            replay: server.then(|| Mutex::new(LruCache::new(NonZeroUsize::new(32768).unwrap()))),
        }))
    }
    fn remember(&self, token: &[u8]) -> Result<()> {
        if let Some(cache) = &self.replay {
            let digest = ring::digest::digest(&ring::digest::SHA256, token);
            let id = digest.as_ref()[..16].try_into().unwrap();
            ensure!(
                cache.lock().expect("SSR replay lock").put(id, ()).is_none(),
                "SSR replay"
            );
        }
        Ok(())
    }
    fn check_uid(&self, value: u32) -> Result<()> {
        ensure!(self.uid.is_none_or(|id| id == value), "unknown SSR user");
        Ok(())
    }
    fn uid(&self) -> Result<u32> {
        Ok(self.uid.unwrap_or(u32::from_le_bytes(random()?)))
    }
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut data = [0; N];
    fill(&mut data)?;
    Ok(data)
}
fn fill(data: &mut [u8]) -> Result<()> {
    SystemRandom::new()
        .fill(data)
        .map_err(|_| anyhow::anyhow!("SSR random unavailable"))
}
fn now() -> Result<u32> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as u32)
}
fn check_time(stamp: u32) -> Result<()> {
    ensure!(now()?.abs_diff(stamp) <= 24 * 3600, "stale SSR handshake");
    Ok(())
}

pub struct Server(Arc<Settings>);
impl Server {
    pub fn new(options: ShadowsocksR, cipher: &str, password: String) -> Result<Self> {
        Ok(Self(Settings::new(options, cipher, password, true)?))
    }
    pub(crate) async fn accept(&self, stream: Stream) -> Result<(Stream, Destination)> {
        stream::accept(self.0.clone(), stream).await
    }
}

pub(crate) struct Client {
    server: String,
    port: u16,
    resolver: NodeResolver,
    settings: Arc<Settings>,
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
        let settings = Settings::new(
            config.ssr.context("missing ssr settings")?,
            &config.cipher.context("SSR requires cipher")?,
            config
                .password
                .context("SSR requires password")?
                .read(base)?,
            false,
        )?;
        Ok(Self {
            server,
            port,
            resolver,
            settings,
        })
    }
    pub async fn connect(&self, target: &Destination) -> Result<Stream> {
        let socket = self.resolver.tcp(&self.server, self.port).await?;
        socket.set_nodelay(true)?;
        Box::pin(stream::open(self, Box::new(socket), target)).await
    }
}
