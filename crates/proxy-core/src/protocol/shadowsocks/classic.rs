use std::{
    hash::{BuildHasher, RandomState},
    io,
    net::{IpAddr, SocketAddr},
    num::NonZeroUsize,
    pin::Pin,
    sync::{LazyLock, Mutex},
    task::{Context, Poll},
};

use anyhow::{Result, ensure};
use lru::LruCache;
use shadowsocks::{
    context::SharedContext,
    crypto::{
        CipherKind,
        v1::{Cipher, openssl_bytes_to_key},
    },
    relay::{Address, tcprelay::ProxyServerStream, udprelay::crypto_io::decrypt_client_payload},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    sync::Semaphore,
    task::yield_now,
};
use uuid::Uuid;

use crate::{Stream, protocol::datagram::with_receive_buffer};

const KEY_BYTES: usize = 32;
const ENCRYPTED_LENGTH: usize = 2 + 16;
const PREFIX_BYTES: usize = KEY_BYTES + ENCRYPTED_LENGTH;
const TCP_SOURCE_CACHE: NonZeroUsize = NonZeroUsize::new(4096).unwrap();
const TCP_KEYS_PER_SOURCE: usize = 16;
const UDP_PEER_CACHE: NonZeroUsize = NonZeroUsize::new(4096).unwrap();
const TCP_SCAN_BATCH: usize = 64;
const UDP_SCAN_BATCH: usize = 16;

static SCANS: LazyLock<Semaphore> = LazyLock::new(|| {
    let workers = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    Semaphore::new(workers.div_ceil(2))
});
static REPLY_IDS: LazyLock<RandomState> = LazyLock::new(RandomState::new);

pub(super) struct Accounts {
    pub(super) method: CipherKind,
    entries: Box<[Account]>,
    tcp_sources: Mutex<LruCache<IpAddr, RecentKeys>>,
    udp_peers: Mutex<LruCache<SocketAddr, usize>>,
}

#[derive(Clone, Copy, Default)]
struct RecentKeys {
    indices: [usize; TCP_KEYS_PER_SOURCE],
    len: usize,
}

impl RecentKeys {
    fn indices(&self) -> &[usize] {
        &self.indices[..self.len]
    }

    fn remember(&mut self, index: usize) {
        let position = self.indices().iter().position(|&current| current == index);
        let end = position.unwrap_or_else(|| {
            self.len = (self.len + 1).min(TCP_KEYS_PER_SOURCE);
            self.len - 1
        });
        self.indices.copy_within(..end, 1);
        self.indices[0] = index;
    }
}

#[derive(Clone, Copy)]
pub(super) struct Account {
    pub(super) id: Uuid,
    pub(super) reply_id: u64,
    key: [u8; KEY_BYTES],
}

impl Accounts {
    pub(super) fn new(
        method: CipherKind,
        users: impl IntoIterator<Item = (Uuid, String)>,
    ) -> Result<Self> {
        ensure!(
            method.is_aead(),
            "classic Shadowsocks requires an AEAD cipher"
        );
        let cipher_name = method.to_string();
        let entries = users
            .into_iter()
            .map(|(id, password)| {
                let mut key = [0; KEY_BYTES];
                openssl_bytes_to_key(password.as_bytes(), &mut key[..method.key_len()]);
                // Keep a UDP association on its own reply key through panel updates.
                let reply_id = REPLY_IDS.hash_one((&cipher_name, &key));
                Account { id, reply_id, key }
            })
            .collect();
        Ok(Self {
            method,
            entries,
            tcp_sources: Mutex::new(LruCache::new(TCP_SOURCE_CACHE)),
            udp_peers: Mutex::new(LruCache::new(UDP_PEER_CACHE)),
        })
    }

    pub(super) async fn accept(
        &self,
        context: SharedContext,
        mut stream: Stream,
        source: IpAddr,
    ) -> Result<(Stream, Address, Uuid)> {
        let salt_len = self.method.salt_len();
        let prefix_len = salt_len + ENCRYPTED_LENGTH;
        let mut prefix = [0; PREFIX_BYTES];
        stream.read_exact(&mut prefix[..prefix_len]).await?;
        let (salt, encrypted_length) = prefix[..prefix_len].split_at(salt_len);
        let account_index = self.find_tcp_key(source, salt, encrypted_length).await?;
        let account = &self.entries[account_index];
        // Replay the wire prefix to the standard reader so it validates the
        // complete request and continues with the correct AEAD nonce.
        let stream = FirstRecord {
            prefix,
            position: 0,
            prefix_len,
            stream,
        };
        let mut stream =
            ProxyServerStream::from_stream(context, stream, self.method, account.key(self.method));
        let address = stream.handshake().await?;
        self.tcp_sources
            .lock()
            .expect("Shadowsocks TCP key cache poisoned")
            .get_or_insert_mut(source, RecentKeys::default)
            .remember(account_index);
        Ok((Box::new(stream), address, account.id))
    }

    async fn find_tcp_key(
        &self,
        source: IpAddr,
        salt: &[u8],
        encrypted_length: &[u8],
    ) -> Result<usize> {
        let recent = self
            .tcp_sources
            .lock()
            .expect("Shadowsocks TCP key cache poisoned")
            .get(&source)
            .copied()
            .unwrap_or_default();
        let matches_length = |&index: &usize| {
            let mut length = [0; ENCRYPTED_LENGTH];
            length.copy_from_slice(encrypted_length);
            Cipher::new(self.method, self.entries[index].key(self.method), salt)
                .decrypt_packet(&mut length)
        };
        if let Some(index) = recent.indices().iter().copied().find(matches_length) {
            return Ok(index);
        }
        let _slot = SCANS.acquire().await?;
        for start in (0..self.entries.len()).step_by(TCP_SCAN_BATCH) {
            let end = (start + TCP_SCAN_BATCH).min(self.entries.len());
            if let Some(index) = (start..end)
                .filter(|index| !recent.indices().contains(index))
                .find(matches_length)
            {
                return Ok(index);
            }
            yield_now().await;
        }
        anyhow::bail!("invalid Shadowsocks credentials")
    }

    pub(super) async fn authenticate_udp(
        &self,
        context: &SharedContext,
        peer: SocketAddr,
        packet: &mut [u8],
    ) -> Result<(usize, Address, Account)> {
        let salt_len = self.method.salt_len();
        ensure!(
            packet.len() > salt_len + self.method.tag_len(),
            "short Shadowsocks datagram"
        );
        let mut salt = [0; KEY_BYTES];
        salt[..salt_len].copy_from_slice(&packet[..salt_len]);
        let hint = self
            .udp_peers
            .lock()
            .expect("Shadowsocks UDP key cache poisoned")
            .get(&peer)
            .copied();
        if let Some(index) = hint
            && let Some((len, address, _)) = self.try_udp(context, packet, std::iter::once(index))
        {
            context.check_nonce_replay(self.method, &salt[..salt_len])?;
            return Ok((len, address, self.entries[index]));
        }
        let _slot = SCANS.acquire().await?;
        for start in (0..self.entries.len()).step_by(UDP_SCAN_BATCH) {
            let end = (start + UDP_SCAN_BATCH).min(self.entries.len());
            if let Some((len, address, index)) = self.try_udp(
                context,
                packet,
                (start..end).filter(|index| Some(*index) != hint),
            ) {
                context.check_nonce_replay(self.method, &salt[..salt_len])?;
                self.udp_peers
                    .lock()
                    .expect("Shadowsocks UDP key cache poisoned")
                    .put(peer, index);
                return Ok((len, address, self.entries[index]));
            }
            yield_now().await;
        }
        anyhow::bail!("invalid Shadowsocks credentials")
    }

    fn try_udp(
        &self,
        context: &SharedContext,
        packet: &mut [u8],
        candidates: impl IntoIterator<Item = usize>,
    ) -> Option<(usize, Address, usize)> {
        with_receive_buffer(|scratch| {
            let scratch = &mut scratch[..packet.len()];
            for index in candidates {
                let account = self.entries[index];
                scratch.copy_from_slice(packet);
                if let Ok((len, address, _)) = decrypt_client_payload(
                    context,
                    self.method,
                    account.key(self.method),
                    scratch,
                    None,
                ) {
                    packet[..len].copy_from_slice(&scratch[..len]);
                    return Some((len, address, index));
                }
            }
            None
        })
    }
}

impl Account {
    pub(super) fn key(&self, method: CipherKind) -> &[u8] {
        &self.key[..method.key_len()]
    }
}

struct FirstRecord {
    prefix: [u8; PREFIX_BYTES],
    position: usize,
    prefix_len: usize,
    stream: Stream,
}

impl AsyncRead for FirstRecord {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = self.position;
        if start == self.prefix_len {
            return Pin::new(&mut self.stream).poll_read(cx, output);
        }
        let end = start + output.remaining().min(self.prefix_len - start);
        output.put_slice(&self.prefix[start..end]);
        self.position = end;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for FirstRecord {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
