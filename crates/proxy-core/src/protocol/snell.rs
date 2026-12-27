mod profile;
mod record;

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use anyhow::{Context, Result, bail, ensure};
use proxy_config::SnellMode;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::{
    Stream,
    dns::NodeResolver,
    protocol::{Destination, address::Host, datagram::DatagramBuffer},
};

use record::{MAX_RECORD, Replay};

pub type ServerStream = record::RecordStream<Stream>;
use record::RecordStream;

#[derive(Clone)]
struct Profile {
    psk: Arc<Zeroizing<Vec<u8>>>,
    version: u8,
    replay: Option<Arc<Replay>>,
    shape: Option<Arc<profile::Shape>>,
    raw: bool,
}

impl Profile {
    fn new(psk: String, version: u8, mode: Option<SnellMode>) -> Result<Self> {
        let psk = Arc::new(Zeroizing::new(psk.into_bytes()));
        ensure!(!psk.is_empty(), "Snell PSK is empty");
        match (version, mode) {
            (1..=5, None) => {}
            (6, _) => {
                ensure!(
                    (12..=255).contains(&psk.len()),
                    "Snell v6 PSK must contain 12 to 255 bytes"
                );
            }
            _ => bail!("Snell supports v1–v6; mode applies only to v6"),
        }
        let shape = (version == 6 && matches!(mode, None | Some(SnellMode::Default)))
            .then(|| Arc::new(profile::Shape::new(&psk)));
        Ok(Self {
            psk,
            version,
            shape,
            raw: mode == Some(SnellMode::UnsafeRaw),
            replay: None,
        })
    }
}

pub struct Server(Profile);

pub enum Request {
    Connect(Destination),
    Udp,
}

impl Server {
    pub fn new(psk: String, version: u8, mode: Option<SnellMode>) -> Result<Self> {
        let mut profile = Profile::new(psk, version, mode)?;
        profile.replay = Some(Arc::new(Replay::default()));
        Ok(Self(profile))
    }

    pub fn stream(&self, stream: Stream) -> ServerStream {
        RecordStream::new(stream, self.0.clone())
    }
}

impl RecordStream<Stream> {
    pub async fn request(&mut self) -> Result<Request> {
        ensure!(self.read_u8().await? == 1, "invalid Snell request version");
        let command = self.read_u8().await?;
        let id_length = usize::from(self.read_u8().await?);
        let mut id = [0; 255];
        self.read_exact(&mut id[..id_length]).await?;
        self.set_reuse(command == 5);
        self.set_packet_mode(command == 6);
        match command {
            1 | 5 => {
                let host = read_host(self).await?;
                let port = self.read_u16().await?;
                ensure!(port != 0, "Snell target port is zero");
                Ok(Request::Connect(Destination { host, port }))
            }
            6 if self.version() >= 3 => Ok(Request::Udp),
            _ => bail!("unsupported Snell command {command}"),
        }
    }
}

pub async fn respond(stream: &mut ServerStream, success: bool) -> Result<()> {
    if success {
        stream.write_u8(0).await?;
    } else {
        stream.write_all(&[2, 1, 0]).await?;
    }
    stream.flush().await?;
    Ok(())
}

pub struct Client {
    server: String,
    port: u16,
    profile: Profile,
    resolver: NodeResolver,
    layers: Option<Box<crate::transport::TcpLayers>>,
}

impl Client {
    pub(crate) fn new(
        server: String,
        port: u16,
        psk: String,
        version: u8,
        mode: Option<SnellMode>,
        resolver: NodeResolver,
        layers: Option<Box<crate::transport::TcpLayers>>,
    ) -> Result<Self> {
        ensure!(!server.is_empty() && port != 0, "invalid Snell endpoint");
        Ok(Self {
            server,
            port,
            profile: Profile::new(psk, version, mode)?,
            resolver,
            layers,
        })
    }

    async fn dial(&self, request: &[u8]) -> Result<Stream> {
        let socket = self.resolver.tcp(&self.server, self.port).await?;
        socket.set_nodelay(true)?;
        if let Some(layers) = &self.layers {
            let stream = Box::pin(layers.connect(socket)).await?;
            return self.start(stream, request).await;
        }
        self.start(socket, request).await
    }

    async fn start(
        &self,
        socket: impl crate::transport::ProxyIo,
        request: &[u8],
    ) -> Result<Stream> {
        let mut stream = RecordStream::new(socket, self.profile.clone());
        stream.write_all(request).await?;
        stream.flush().await?;
        // Some servers combine the success byte with the first target payload.
        stream.expect_reply();
        stream.set_packet_mode(request.get(1) == Some(&6));
        stream.set_reuse(self.profile.version == 2);
        Ok(Box::new(stream))
    }

    pub async fn connect(&self, target: &Destination) -> Result<Stream> {
        let command = if self.profile.version == 2 { 5 } else { 1 };
        let mut request = vec![1, command, 0];
        let host = match &target.host {
            Host::Domain(name) => name.clone(),
            Host::Ip(ip) => ip.to_string(),
        };
        write_host(&host, &mut request)?;
        request.extend(target.port.to_be_bytes());
        self.dial(&request).await
    }

    pub async fn udp(&self) -> Result<Datagrams> {
        ensure!(
            self.profile.version >= 3,
            "Snell v1 and v2 support TCP only"
        );
        Ok(Datagrams {
            stream: self.dial(&[1, 6, 0]).await?,
            buffer: vec![0; max_payload(self.profile.version)],
        })
    }
}

pub struct Datagrams {
    stream: Stream,
    buffer: Vec<u8>,
}

impl Datagrams {
    pub async fn send(&mut self, target: &Destination, data: &[u8]) -> Result<()> {
        let mut record = Vec::with_capacity(data.len() + 20);
        record.push(1);
        match &target.host {
            Host::Domain(host) => write_host(host, &mut record)?,
            Host::Ip(ip) => {
                record.push(0);
                write_ip(*ip, &mut record);
            }
        }
        record.extend(target.port.to_be_bytes());
        record.extend_from_slice(data);
        write_packet(&mut self.stream, &record, self.buffer.len()).await
    }

    pub async fn receive(&mut self) -> Result<(DatagramBuffer, Destination)> {
        let size = self.stream.read(&mut self.buffer).await?;
        ensure!(size != 0, "Snell datagram stream closed");
        let mut record = &self.buffer[..size];
        let ip = read_ip(&mut record).await?;
        let port = record.read_u16().await?;
        Ok((
            DatagramBuffer::copy(record),
            Destination {
                host: Host::Ip(ip),
                port,
            },
        ))
    }
}

pub async fn read_request(
    reader: &mut (impl AsyncRead + Unpin),
    buffer: &mut Vec<u8>,
    max_record: usize,
) -> Result<(Destination, Vec<u8>)> {
    buffer.resize(max_record, 0);
    let size = reader.read(buffer).await?;
    ensure!(size != 0, "Snell datagram stream closed");
    let mut record = &buffer[..size];
    ensure!(record.read_u8().await? == 1, "invalid Snell UDP command");
    let length = usize::from(record.read_u8().await?);
    let host = if length == 0 {
        Host::Ip(read_ip(&mut record).await?)
    } else {
        read_name(&mut record, length).await?
    };
    let port = record.read_u16().await?;
    ensure!(port > 0, "Snell UDP target port is zero");
    Ok((Destination { host, port }, record.to_vec()))
}

pub async fn write_reply(
    writer: &mut (impl AsyncWrite + Unpin),
    source: &Destination,
    data: &[u8],
    max_record: usize,
) -> Result<()> {
    let Host::Ip(ip) = source.host else {
        bail!("Snell UDP reply requires a source IP");
    };
    let mut record = Vec::with_capacity(data.len() + 19);
    write_ip(ip, &mut record);
    record.extend(source.port.to_be_bytes());
    record.extend_from_slice(data);
    write_packet(writer, &record, max_record).await
}

pub fn max_payload(version: u8) -> usize {
    if version == 6 {
        usize::from(u16::MAX)
    } else {
        MAX_RECORD
    }
}

async fn write_packet(
    writer: &mut (impl AsyncWrite + Unpin),
    record: &[u8],
    max_record: usize,
) -> Result<()> {
    ensure!(
        record.len() <= max_record,
        "Snell UDP payload exceeds record size"
    );
    writer.write_all(record).await?;
    writer.flush().await?;
    Ok(())
}

fn write_ip(ip: IpAddr, buffer: &mut Vec<u8>) {
    match ip {
        IpAddr::V4(ip) => {
            buffer.push(4);
            buffer.extend(ip.octets());
        }
        IpAddr::V6(ip) => {
            buffer.push(6);
            buffer.extend(ip.octets());
        }
    }
}

async fn read_ip(reader: &mut (impl AsyncRead + Unpin)) -> Result<IpAddr> {
    match reader.read_u8().await? {
        4 => {
            let mut ip = [0; 4];
            reader.read_exact(&mut ip).await?;
            Ok(Ipv4Addr::from(ip).into())
        }
        6 => {
            let mut ip = [0; 16];
            reader.read_exact(&mut ip).await?;
            Ok(Ipv6Addr::from(ip).into())
        }
        _ => bail!("invalid Snell UDP address family"),
    }
}

async fn read_host(reader: &mut (impl AsyncRead + Unpin)) -> Result<Host> {
    let length = usize::from(reader.read_u8().await?);
    read_name(reader, length).await
}

async fn read_name(reader: &mut (impl AsyncRead + Unpin), length: usize) -> Result<Host> {
    ensure!(length > 0, "Snell host is empty");
    let mut bytes = vec![0; length];
    reader.read_exact(&mut bytes).await?;
    let text = String::from_utf8(bytes).context("invalid Snell host encoding")?;
    Ok(text.parse().map(Host::Ip).unwrap_or(Host::Domain(text)))
}

fn write_host(host: &str, output: &mut Vec<u8>) -> Result<()> {
    ensure!(!host.is_empty(), "Snell host is empty");
    output.push(
        host.len()
            .try_into()
            .context("Snell hostname is too long")?,
    );
    output.extend_from_slice(host.as_bytes());
    Ok(())
}
