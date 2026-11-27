use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use anyhow::{Result, ensure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use uuid::Uuid;

use super::Destination;
use crate::Stream;

pub mod encryption;
pub mod xudp;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Tcp,
    Udp,
    Xudp,
}

pub struct Request {
    pub user: Uuid,
    pub command: Command,
    pub destination: Option<Destination>,
}

pub async fn read_request(stream: &mut (impl AsyncRead + Unpin + ?Sized)) -> Result<Request> {
    ensure!(stream.read_u8().await? == 0, "unsupported VLESS version");
    let mut uuid = [0; 16];
    stream.read_exact(&mut uuid).await?;
    let addon_length = stream.read_u8().await?;
    ensure!(addon_length == 0, "unsupported VLESS addons");
    let command = match stream.read_u8().await? {
        1 => Command::Tcp,
        2 => Command::Udp,
        3 => Command::Xudp,
        _ => anyhow::bail!("unsupported VLESS command"),
    };
    let destination = if command == Command::Xudp {
        None
    } else {
        Some(Destination::read_vless(stream).await?)
    };
    Ok(Request {
        user: Uuid::from_bytes(uuid),
        command,
        destination,
    })
}

pub async fn write_request(
    stream: &mut (impl AsyncWrite + Unpin + ?Sized),
    user: Uuid,
    destination: &Destination,
    command: Command,
) -> Result<()> {
    let mut header = Vec::with_capacity(64);
    header.push(0);
    header.extend(user.as_bytes());
    let method = match command {
        Command::Tcp => 1,
        Command::Udp => 2,
        Command::Xudp => 3,
    };
    header.extend([0, method]);
    if method != 3 {
        destination.write_vless(&mut header);
    }
    stream.write_all(&header).await?;
    stream.flush().await?;
    Ok(())
}

pub async fn write_response(stream: &mut (impl AsyncWrite + Unpin + ?Sized)) -> Result<()> {
    stream.write_all(&[0, 0]).await?;
    stream.flush().await?;
    Ok(())
}

pub fn response_stream(stream: Stream) -> Stream {
    Box::new(ResponseStream {
        stream,
        header: [0; 2],
        read: 0,
        skip: 0,
    })
}

struct ResponseStream {
    stream: Stream,
    header: [u8; 2],
    read: usize,
    skip: usize,
}

impl AsyncRead for ResponseStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while this.read < 2 {
            let mut buffer = ReadBuf::new(&mut this.header[this.read..]);
            ready!(Pin::new(&mut this.stream).poll_read(cx, &mut buffer))?;
            if buffer.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            this.read += buffer.filled().len();
            if this.read == 2 {
                if this.header[0] != 0 {
                    return Poll::Ready(Err(io::Error::other("invalid VLESS response version")));
                }
                this.skip = this.header[1] as usize;
            }
        }
        while this.skip != 0 {
            let mut scratch = [0; 255];
            let mut buffer = ReadBuf::new(&mut scratch[..this.skip]);
            ready!(Pin::new(&mut this.stream).poll_read(cx, &mut buffer))?;
            if buffer.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            this.skip -= buffer.filled().len();
        }
        Pin::new(&mut this.stream).poll_read(cx, output)
    }
}

impl AsyncWrite for ResponseStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::address::Host;

    #[tokio::test]
    async fn request_preserves_command_user_and_destination() {
        let (mut writer, mut reader) = tokio::io::duplex(128);
        let uuid = Uuid::from_u128(0x623e4567e89b42d34826426614174000);
        let address = Destination {
            host: Host::Domain("proxy.example.org".into()),
            port: 53,
        };
        write_request(&mut writer, uuid, &address, Command::Udp)
            .await
            .unwrap();
        let request = read_request(&mut reader).await.unwrap();
        assert_eq!(request.user, uuid);
        assert_eq!(request.command, Command::Udp);
        assert_eq!(request.destination, Some(address));
    }

    #[tokio::test]
    async fn response_preserves_first_payload() {
        let (mut writer, reader) = tokio::io::duplex(128);
        writer.write_all(&[0, 2, 1, 2, 3, 4, 5]).await.unwrap();
        writer.shutdown().await.unwrap();
        let mut stream = response_stream(Box::new(reader));
        let mut payload = Vec::new();
        stream.read_to_end(&mut payload).await.unwrap();
        assert_eq!(payload, [3, 4, 5]);
    }
}
