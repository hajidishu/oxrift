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

// rustls may request only a few KiB per read. Feed it several records from
// one socket read, retaining a budget permit only while bytes remain.
pub(crate) struct TlsSocket {
    socket: TcpStream,
    budget: Option<BufferBudget>,
    pending: Option<Ciphertext>,
    warmup: usize,
}

pub(super) fn prepare_download(stream: &mut dyn crate::transport::ProxyIo, budget: &BufferBudget) {
    let transport = crate::protocol::vless::response_transport(stream);
    if let Some(tls) = transport.downcast_mut::<tokio_rustls::client::TlsStream<TlsSocket>>() {
        let socket = tls.get_mut().0;
        socket.enable_read_ahead(budget);
        socket.warmup = CHUNK;
    }
}

// A fast source can queue megabytes while the TLS receiver catches up.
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

impl TlsSocket {
    pub(crate) fn new(socket: TcpStream) -> Self {
        Self {
            socket,
            budget: None,
            pending: None,
            warmup: 0,
        }
    }

    pub(super) fn enable_read_ahead(&mut self, budget: &BufferBudget) {
        self.budget.get_or_insert_with(|| budget.clone());
    }
}

impl AsyncRead for TlsSocket {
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

impl AsyncWrite for TlsSocket {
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
