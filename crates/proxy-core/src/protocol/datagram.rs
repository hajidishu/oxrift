use anyhow::{Result, ensure};
use bytes::{Buf, BytesMut};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
};

use crate::{
    Stream,
    protocol::{Destination, mieru, quic, shadowsocks, socks5, trojan, vless::xudp},
};

pub enum DatagramLink {
    Direct(UdpSocket),
    Socks5(Box<socks5::Datagrams>),
    Mieru(Box<mieru::udp::Datagrams>),
    LengthPrefixed { stream: Stream, input: BytesMut },
    Shadowsocks(Box<shadowsocks::UdpClient>),
    Quic(Box<quic::UdpAssociation>),
    Trojan(Box<trojan::Datagrams>),
    Xudp(Box<xudp::Datagrams>),
}

impl DatagramLink {
    pub async fn send(&mut self, destination: &Destination, data: &[u8]) -> Result<()> {
        match self {
            Self::Direct(socket) => {
                socket.send(data).await?;
            }
            Self::LengthPrefixed { stream, .. } => {
                stream.write_u16(data.len().try_into()?).await?;
                stream.write_all(data).await?;
                stream.flush().await?;
            }
            Self::Mieru(socket) => socket.send(destination, data).await?,
            Self::Socks5(socket) => socket.send(destination, data).await?,
            Self::Shadowsocks(socket) => socket.send(destination, data).await?,
            Self::Quic(socket) => socket.send(destination, data).await?,
            Self::Trojan(socket) => socket.send(destination, data).await?,
            Self::Xudp(socket) => socket.send(destination, data).await?,
        }
        Ok(())
    }

    pub async fn receive(&mut self) -> Result<Vec<u8>> {
        match self {
            Self::Direct(socket) => loop {
                socket.readable().await?;
                let mut buffer = vec![0; 65_536];
                match socket.try_recv(&mut buffer) {
                    Ok(size) => {
                        buffer.truncate(size);
                        return Ok(buffer);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(error) => return Err(error.into()),
                }
            },
            Self::LengthPrefixed { stream, input } => loop {
                if input.len() >= 2 {
                    let length = u16::from_be_bytes([input[0], input[1]]) as usize;
                    if input.len() >= length + 2 {
                        input.advance(2);
                        return Ok(input.split_to(length).to_vec());
                    }
                    input.reserve(length + 2 - input.len());
                } else {
                    input.reserve(2);
                }
                ensure!(stream.read_buf(input).await? != 0, "datagram stream closed");
            },
            Self::Mieru(socket) => socket.receive().await,
            Self::Socks5(socket) => socket.receive().await,
            Self::Shadowsocks(socket) => socket.receive().await,
            Self::Quic(socket) => socket.receive().await,
            Self::Trojan(socket) => socket.receive().await,
            Self::Xudp(socket) => socket.receive().await,
        }
    }
}
