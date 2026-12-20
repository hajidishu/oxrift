use std::{
    cell::Cell,
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    sync::OwnedSemaphorePermit,
};

use super::{BufferBudget, CHUNK, TLS_CHUNK};

thread_local! {
    static SPARE: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

struct Ciphertext {
    bytes: Vec<u8>,
    end: usize,
    offset: usize,
    _permit: OwnedSemaphorePermit,
}

impl Drop for Ciphertext {
    fn drop(&mut self) {
        let _ = SPARE.try_with(|slot| slot.set(std::mem::take(&mut self.bytes)));
    }
}

// Share one read-ahead implementation for TLS and Shadowsocks records.
// Only unread ciphertext retains a permit from the relay budget.
pub(crate) struct BufferedSocket {
    socket: TcpStream,
    budget: Option<BufferBudget>,
    pending: Option<Ciphertext>,
    warmup: usize,
    #[cfg(target_os = "linux")]
    tune_upload: bool,
}

// Record-oriented protocols often read a small header followed by the body.
// Start read-ahead only after the initial exchange has become a bulk upload.
pub fn buffered_upload(mut stream: crate::Stream, budget: &BufferBudget) -> crate::Stream {
    use std::any::Any;
    let io = &mut *stream as &mut dyn Any;
    if let Some(tls) = io.downcast_mut::<tokio_rustls::server::TlsStream<BufferedSocket>>() {
        tls.get_mut().0.prepare_read_ahead(budget);
    } else if io.is::<TcpStream>() {
        let socket = (stream as Box<dyn Any>)
            .downcast::<TcpStream>()
            .expect("raw socket");
        let mut socket = BufferedSocket::new(*socket);
        socket.prepare_read_ahead(budget);
        // Only the raw Shadowsocks input needs extra TCP backpressure.
        #[cfg(target_os = "linux")]
        {
            socket.tune_upload = true;
        }
        return Box::new(socket);
    }
    stream
}

pub(super) fn prepare_download(stream: &mut dyn crate::transport::ProxyIo, budget: &BufferBudget) {
    let transport = crate::protocol::vless::response_transport(stream);
    if let Some(tls) = transport.downcast_mut::<tokio_rustls::client::TlsStream<BufferedSocket>>() {
        tls.get_mut().0.prepare_read_ahead(budget);
    }
}

// A fast source can queue megabytes while the relay catches up.
// Leave Linux receive autotuning alone on paths with appreciable latency.
#[cfg(target_os = "linux")]
pub(super) fn tune_source(source: &TcpStream) {
    use std::{mem, os::fd::AsRawFd};

    let mut info = mem::MaybeUninit::<libc::tcp_info>::zeroed();
    let mut len = mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: the live socket and writable, zero-filled TCP_INFO buffer cover
    // the entire requested length. Older kernels may return a shorter prefix.
    let result = unsafe {
        libc::getsockopt(
            source.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            info.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if result != 0 || (len as usize) < mem::offset_of!(libc::tcp_info, tcpi_rtt) + 4 {
        return;
    }
    // SAFETY: the kernel returned the RTT field and the struct contains only integers.
    let rtt_us = unsafe { info.assume_init() }.tcpi_rtt;
    if (1..=250).contains(&rtt_us) {
        let _ = socket2::SockRef::from(source).set_recv_buffer_size(512 * 1024);
    }
}

impl BufferedSocket {
    pub(crate) fn new(socket: TcpStream) -> Self {
        Self {
            socket,
            budget: None,
            pending: None,
            warmup: 0,
            #[cfg(target_os = "linux")]
            tune_upload: false,
        }
    }

    fn prepare_read_ahead(&mut self, budget: &BufferBudget) {
        self.enable_read_ahead(budget);
        self.warmup = CHUNK;
    }

    pub(super) fn enable_read_ahead(&mut self, budget: &BufferBudget) {
        self.budget.get_or_insert_with(|| budget.clone());
    }
}

impl AsyncRead for BufferedSocket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.pending.is_none() {
            let Some(budget) = &this.budget else {
                return Pin::new(&mut this.socket).poll_read(cx, dst);
            };
            // Leave short responses on the direct read path.
            if this.warmup != 0 {
                let before = dst.filled().len();
                ready!(Pin::new(&mut this.socket).poll_read(cx, dst))?;
                this.warmup = this.warmup.saturating_sub(dst.filled().len() - before);
                return Poll::Ready(Ok(()));
            }
            ready!(this.socket.poll_read_ready(cx))?;
            #[cfg(target_os = "linux")]
            if this.tune_upload {
                this.tune_upload = false;
                tune_source(&this.socket);
            }
            // Leave room to forward already buffered data in both directions.
            let Ok(mut permit) = budget.try_packet(TLS_CHUNK + 2 * CHUNK) else {
                return Pin::new(&mut this.socket).poll_read(cx, dst);
            };
            drop(permit.split(2));
            let mut block = Ciphertext {
                bytes: SPARE.with(Cell::take),
                end: 0,
                offset: 0,
                _permit: permit,
            };
            block.bytes.resize(TLS_CHUNK, 0);
            let mut buf = ReadBuf::new(&mut block.bytes);
            ready!(Pin::new(&mut this.socket).poll_read(cx, &mut buf))?;
            block.end = buf.filled().len();
            if block.end == 0 {
                return Poll::Ready(Ok(()));
            }
            this.pending = Some(block);
        }
        let block = this.pending.as_mut().expect("buffered TLS input");
        let n = dst.remaining().min(block.end - block.offset);
        dst.put_slice(&block.bytes[block.offset..block.offset + n]);
        block.offset += n;
        if block.offset == block.end {
            this.pending = None;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for BufferedSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write(cx, data)
    }

    fn is_write_vectored(&self) -> bool {
        self.socket.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write_vectored(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}
