use anyhow::{Result, bail, ensure};
use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    Stream,
    protocol::{
        Destination,
        address::Host,
        datagram::{DatagramBuffer, read_length_prefixed},
    },
};

pub use proxy_config::UotVersion as Version;

const LEGACY_HOST: &str = "sp.udp-over-tcp.arpa";
const V2_HOST: &str = "sp.v2.udp-over-tcp.arpa";

pub fn service(version: Version) -> Destination {
    let name = match version {
        Version::V1 => LEGACY_HOST,
        Version::V2 => V2_HOST,
    };
    Destination {
        host: Host::Domain(name.to_owned()),
        port: 0,
    }
}

pub fn version(destination: &Destination) -> Option<Version> {
    let Host::Domain(name) = &destination.host else {
        return None;
    };
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.eq_ignore_ascii_case(V2_HOST) {
        Some(Version::V2)
    } else if name.eq_ignore_ascii_case(LEGACY_HOST) {
        Some(Version::V1)
    } else {
        None
    }
}

pub(crate) fn validate_stream_target(destination: &Destination) -> Result<()> {
    ensure!(
        destination.port != 0 || version(destination).is_some(),
        "target port is zero"
    );
    Ok(())
}

pub(crate) fn write_fixed_request(destination: &Destination, output: &mut Vec<u8>) -> Result<()> {
    validate_address(destination)?;
    output.push(1);
    destination.write_socks(output);
    Ok(())
}

pub async fn read_request(
    reader: &mut (impl AsyncRead + Unpin + ?Sized),
    version: Version,
) -> Result<Option<Destination>> {
    if version == Version::V1 {
        return Ok(None);
    }
    let mode = reader.read_u8().await?;
    ensure!(mode <= 1, "invalid UDP-over-TCP mode");
    let destination = Destination::read_socks_endpoint(reader).await?;
    ensure!(mode == 0 || destination.port > 0, "UDP target port is zero");
    Ok((mode == 1).then_some(destination))
}

#[derive(Default)]
pub struct Reader {
    input: BytesMut,
    address: Option<Destination>,
}

impl Reader {
    // Retain both the address and any partial payload if the receive future is
    // dropped by a select while the same association is sending a packet.
    pub async fn read(
        &mut self,
        stream: &mut (impl AsyncRead + Unpin),
        addressed: bool,
    ) -> Result<(DatagramBuffer, Option<Destination>)> {
        if addressed && self.address.is_none() {
            self.fill(stream, 1).await?;
            let size = match self.input[0] {
                0 => 7,
                1 => 19,
                2 => {
                    self.fill(stream, 2).await?;
                    4 + usize::from(self.input[1])
                }
                kind => bail!("unknown UDP-over-TCP address type {kind}"),
            };
            self.fill(stream, size).await?;
            self.address = Some(Destination::read_uot(&mut &self.input[..size]).await?);
            self.input.advance(size);
        }
        let packet = read_length_prefixed(stream, &mut self.input).await?;
        Ok((packet, self.address.take()))
    }

    async fn fill(&mut self, reader: &mut (impl AsyncRead + Unpin), size: usize) -> Result<()> {
        while self.input.len() < size {
            self.input.reserve(size - self.input.len());
            ensure!(
                reader.read_buf(&mut self.input).await? != 0,
                "UoT stream closed"
            );
        }
        Ok(())
    }
}

pub async fn write_packet(
    writer: &mut (impl AsyncWrite + Unpin + ?Sized),
    destination: Option<&Destination>,
    data: &[u8],
) -> Result<()> {
    let length = u16::try_from(data.len())?;
    if let Some(destination) = destination {
        validate_address(destination)?;
        let mut output = Vec::with_capacity(data.len() + 20);
        destination.write_uot(&mut output);
        output.extend_from_slice(&length.to_be_bytes());
        output.extend_from_slice(data);
        writer.write_all(&output).await?;
    } else {
        writer.write_u16(length).await?;
        writer.write_all(data).await?;
    }
    writer.flush().await?;
    Ok(())
}

fn validate_address(destination: &Destination) -> Result<()> {
    ensure!(destination.port > 0, "UDP target port is zero");
    if let Host::Domain(name) = &destination.host {
        ensure!(
            !name.is_empty() && name.len() <= 255,
            "invalid UoT hostname length"
        );
    }
    Ok(())
}

pub struct Datagrams {
    stream: Stream,
    reader: Reader,
    addressed: bool,
}

impl Datagrams {
    pub(crate) fn new(stream: Stream, version: Version) -> Self {
        Self {
            stream,
            reader: Reader::default(),
            addressed: version == Version::V1,
        }
    }

    pub(crate) async fn open(
        mut stream: Stream,
        version: Version,
        target: &Destination,
    ) -> Result<Self> {
        if version == Version::V2 {
            let mut request = Vec::new();
            write_fixed_request(target, &mut request)?;
            stream.write_all(&request).await?;
            stream.flush().await?;
        }
        Ok(Self::new(stream, version))
    }

    pub(crate) async fn send(&mut self, destination: &Destination, data: &[u8]) -> Result<()> {
        write_packet(
            &mut *self.stream,
            self.addressed.then_some(destination),
            data,
        )
        .await
    }

    pub(crate) async fn receive(&mut self) -> Result<(DatagramBuffer, Option<Destination>)> {
        self.reader.read(&mut self.stream, self.addressed).await
    }
}
