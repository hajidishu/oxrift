mod client;

pub use client::{Client, Datagrams};

use std::net::SocketAddr;

use anyhow::{Result, ensure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::{Destination, address::Host, uot};

pub enum Request {
    Connect(Destination),
    Associate,
}

pub async fn request(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin + ?Sized),
) -> Result<Request> {
    ensure!(stream.read_u8().await? == 5, "invalid SOCKS version");
    let length = stream.read_u8().await? as usize;
    let mut methods = [0; 255];
    stream.read_exact(&mut methods[..length]).await?;
    if !methods[..length].contains(&0) {
        stream.write_all(&[5, 255]).await?;
        anyhow::bail!("SOCKS client does not accept no-authentication mode");
    }
    stream.write_all(&[5, 0]).await?;
    stream.flush().await?;
    read_command(stream).await
}

pub async fn read_command(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin + ?Sized),
) -> Result<Request> {
    let mut header = [0; 3];
    stream.read_exact(&mut header).await?;
    match header {
        [5, 1, 0] => {
            let target = Destination::read_socks_endpoint(stream).await?;
            uot::validate_stream_target(&target)?;
            Ok(Request::Connect(target))
        }
        [5, 3, 0] => {
            Destination::read_socks_endpoint(stream).await?;
            Ok(Request::Associate)
        }
        _ => {
            respond(stream, 7).await?;
            anyhow::bail!("unsupported SOCKS5 request");
        }
    }
}

pub(super) fn encode_command(command: u8, destination: &Destination) -> Vec<u8> {
    let mut bytes = vec![5, command, 0];
    destination.write_socks(&mut bytes);
    bytes
}

pub(super) async fn read_reply(
    stream: &mut (impl AsyncRead + Unpin + ?Sized),
) -> Result<Destination> {
    let mut reply = [0; 3];
    stream.read_exact(&mut reply).await?;
    ensure!(
        reply[0] == 5 && reply[2] == 0,
        "invalid SOCKS5 upstream response"
    );
    ensure!(
        reply[1] == 0,
        "SOCKS5 upstream request failed with code {}",
        reply[1]
    );
    Destination::read_socks_endpoint(stream).await
}

pub async fn respond(stream: &mut (impl AsyncWrite + Unpin + ?Sized), code: u8) -> Result<()> {
    stream.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    stream.flush().await?;
    Ok(())
}

pub async fn respond_at(
    stream: &mut (impl AsyncWrite + Unpin + ?Sized),
    code: u8,
    address: SocketAddr,
) -> Result<()> {
    let mut reply = vec![5, code, 0];
    Destination {
        host: Host::Ip(address.ip()),
        port: address.port(),
    }
    .write_socks(&mut reply);
    stream.write_all(&reply).await?;
    stream.flush().await?;
    Ok(())
}
