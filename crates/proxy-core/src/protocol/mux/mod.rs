mod h2mux;
mod padding;
mod pool;
mod smux;
mod yamux;

use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use anyhow::{Result, bail, ensure};
use proxy_config::{MultiplexInbound, MultiplexProtocol};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{mpsc, oneshot},
};
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::{
    Stream,
    protocol::address::{Destination, Host},
};

pub(crate) use pool::Pool;

const SERVICE: &str = "sp.mux.sing-box.arpa";
const PORT: u16 = 444;
type Open = oneshot::Sender<Result<Stream>>;

pub fn is_service(target: &Destination) -> bool {
    target.port == PORT && matches!(&target.host, Host::Domain(host) if host == SERVICE)
}

pub(crate) fn service() -> Destination {
    Destination {
        host: Host::Domain(SERVICE.to_owned()),
        port: PORT,
    }
}

pub struct Incoming {
    streams: mpsc::Receiver<Stream>,
    protocol: MultiplexProtocol,
    padded: bool,
    _driver: DropGuard,
}

impl Incoming {
    pub fn permits(&self, settings: &MultiplexInbound) -> bool {
        settings.protocols().contains(&self.protocol) && (self.padded || !settings.require_padding)
    }

    pub async fn next(&mut self) -> Option<Stream> {
        self.streams.recv().await
    }
}

pub async fn accept(mut stream: Stream, settings: &MultiplexInbound) -> Result<Incoming> {
    let version = stream.read_u8().await?;
    ensure!(version <= 1, "unknown sing-mux version");
    let protocol = match stream.read_u8().await? {
        0 => MultiplexProtocol::Smux,
        1 => MultiplexProtocol::Yamux,
        2 => MultiplexProtocol::H2mux,
        _ => bail!("unsupported sing-mux protocol"),
    };
    ensure!(
        settings.protocols().contains(&protocol),
        "sing-mux protocol is disabled"
    );
    let padded = version == 1 && stream.read_u8().await? != 0;
    ensure!(
        padded || !settings.require_padding,
        "sing-mux padding is required"
    );
    if padded {
        let size = stream.read_u16().await?;
        padding::discard(&mut stream, size).await?;
        stream = Box::new(padding::Padding::new(stream));
    }
    let limit = settings.stream_limit()?;
    let (sender, streams) = mpsc::channel(limit);
    let cancel = CancellationToken::new();
    let lifetime = cancel.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = lifetime.cancelled() => {},
            _ = async {
                match protocol {
                    MultiplexProtocol::H2mux => h2mux::accept(stream, sender, limit).await,
                    MultiplexProtocol::Smux => smux::accept(stream, sender, limit).await,
                    MultiplexProtocol::Yamux => yamux::accept(stream, sender, limit).await,
                }
            } => {},
        }
    });
    Ok(Incoming {
        streams,
        protocol,
        padded,
        _driver: cancel.drop_guard(),
    })
}

async fn start(mut stream: Stream, protocol: MultiplexProtocol, padded: bool) -> Result<Stream> {
    let code = match protocol {
        MultiplexProtocol::Smux => 0,
        MultiplexProtocol::Yamux => 1,
        MultiplexProtocol::H2mux => 2,
    };
    if padded {
        let size = padding::length()?;
        let mut header = vec![1, code, 1];
        header.extend(size.to_be_bytes());
        header.resize(header.len() + usize::from(size), 0);
        stream.write_all(&header).await?;
        stream = Box::new(padding::Padding::new(stream));
    } else {
        stream.write_all(&[0, code]).await?;
    }
    Ok(stream)
}

pub async fn read_target(stream: &mut Stream) -> Result<Destination> {
    let flags = stream.read_u16().await?;
    ensure!(flags == 0, "only TCP sing-mux streams are supported");
    let target = Destination::read_socks(stream).await?;
    ensure!(
        !matches!(&target.host, Host::Domain(host) if host == SERVICE || host == "_BrutalBwExchange"),
        "invalid sing-mux target"
    );
    Ok(target)
}

pub async fn respond(stream: &mut Stream, accepted: bool) -> io::Result<()> {
    if accepted {
        stream.write_all(&[0]).await?;
        stream.flush().await
    } else {
        // Error status followed by a uvarint length and a UTF-8 message.
        stream.write_all(b"\x01\x0dtarget failed").await?;
        stream.shutdown().await
    }
}

async fn request(mut stream: Stream, target: &Destination, lease: pool::Lease) -> Result<Stream> {
    let mut header = Vec::with_capacity(32);
    header.extend([0, 0]);
    target.write_socks(&mut header);
    stream.write_all(&header).await?;
    stream.flush().await?;
    Ok(Box::new(ResponseStream {
        stream,
        responded: false,
        _lease: lease,
    }))
}

struct ResponseStream {
    stream: Stream,
    responded: bool,
    _lease: pool::Lease,
}

impl AsyncRead for ResponseStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !self.responded {
            let mut byte = [0];
            let mut status = ReadBuf::new(&mut byte);
            ready!(Pin::new(&mut self.stream).poll_read(cx, &mut status))?;
            match status.filled() {
                [0] => self.responded = true,
                [] => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "missing sing-mux response",
                    )));
                }
                _ => {
                    return Poll::Ready(Err(io::Error::other("sing-mux peer rejected the stream")));
                }
            }
        }
        Pin::new(&mut self.stream).poll_read(cx, output)
    }
}

impl AsyncWrite for ResponseStream {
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
