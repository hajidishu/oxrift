use anyhow::{Result, ensure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::protocol::{Destination, address::Host};

pub const MAGIC_HOST: &str = "sp.v2.udp-over-tcp.arpa";

pub(super) fn connected_target(destination: &Destination) -> Vec<u8> {
    let mut bytes = super::encode_target(&Destination {
        host: Host::Domain(MAGIC_HOST.to_owned()),
        port: 0,
    });
    bytes.push(1);
    destination.write_socks(&mut bytes);
    bytes
}

pub async fn read_request(
    reader: &mut (impl AsyncRead + Unpin + ?Sized),
) -> Result<Option<Destination>> {
    let connect = reader.read_u8().await?;
    ensure!(connect <= 1, "invalid UDP-over-TCP mode");
    let destination = Destination::read_socks_endpoint(reader).await?;
    ensure!(
        connect == 0 || destination.port > 0,
        "UDP target port is zero"
    );
    Ok((connect == 1).then_some(destination))
}

pub async fn read_packet(
    reader: &mut (impl AsyncRead + Unpin + ?Sized),
    fixed: Option<&Destination>,
) -> Result<(Destination, Vec<u8>)> {
    let destination = match fixed {
        Some(destination) => destination.clone(),
        None => Destination::read_uot(reader).await?,
    };
    let mut data = vec![0; usize::from(reader.read_u16().await?)];
    reader.read_exact(&mut data).await?;
    Ok((destination, data))
}

pub async fn write_packet(
    writer: &mut (impl AsyncWrite + Unpin + ?Sized),
    destination: Option<&Destination>,
    data: &[u8],
) -> Result<()> {
    let mut output = Vec::with_capacity(data.len() + if destination.is_some() { 20 } else { 2 });
    if let Some(destination) = destination {
        destination.write_uot(&mut output);
    }
    output.extend_from_slice(&u16::try_from(data.len())?.to_be_bytes());
    output.extend_from_slice(data);
    writer.write_all(&output).await?;
    writer.flush().await?;
    Ok(())
}
