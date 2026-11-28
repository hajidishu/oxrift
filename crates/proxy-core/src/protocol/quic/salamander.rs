use std::{
    fmt,
    io::{self, IoSliceMut},
    net::{SocketAddr, UdpSocket},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use blake2::{Blake2b, Digest, digest::consts::U32};
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::ReadBuf;

const SALT: usize = 8;

pub(super) struct Socket {
    io: Arc<tokio::net::UdpSocket>,
    key: Blake2b<U32>,
    random: SystemRandom,
}

impl Socket {
    pub fn new(socket: UdpSocket, password: Arc<str>) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        let io = Arc::new(tokio::net::UdpSocket::from_std(socket)?);
        let mut key = Blake2b::new();
        key.update(password.as_bytes());
        Ok(Self {
            io,
            key,
            random: SystemRandom::new(),
        })
    }

    fn transform(&self, salt: &[u8], data: &mut [u8]) {
        let mut hash = self.key.clone();
        hash.update(salt);
        for (byte, mask) in data.iter_mut().zip(hash.finalize().iter().cycle()) {
            *byte ^= mask;
        }
    }
}

impl fmt::Debug for Socket {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("SalamanderSocket")
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(WriteReady(self.io.clone()))
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let size = SALT + transmit.contents.len();
        let mut scratch = [0u8; 2048];
        let buffer = scratch
            .get_mut(..size)
            .ok_or_else(|| io::Error::other("oversized Salamander packet"))?;
        let (salt, data) = buffer.split_at_mut(SALT);
        self.random
            .fill(salt)
            .map_err(|_| io::Error::other("Salamander salt generation failed"))?;
        data.copy_from_slice(transmit.contents);
        self.transform(salt, data);
        self.io
            .try_send_to(buffer, transmit.destination)
            .map(|_| ())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut scratch = [0u8; 2048];
        let mut incoming = ReadBuf::new(&mut scratch);
        let addr = ready!(self.io.poll_recv_from(cx, &mut incoming))?;
        let size = incoming.filled().len();
        if size <= SALT || size - SALT > bufs[0].len() {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let (salt, encrypted) = scratch[..size].split_at_mut(SALT);
        self.transform(salt, encrypted);
        bufs[0][..encrypted.len()].copy_from_slice(encrypted);
        meta[0] = RecvMeta {
            addr,
            len: encrypted.len(),
            stride: encrypted.len(),
            ecn: None,
            dst_ip: None,
        };
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }
}

#[derive(Debug)]
struct WriteReady(Arc<tokio::net::UdpSocket>);

impl UdpPoller for WriteReady {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_send_ready(cx)
    }
}
