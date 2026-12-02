use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use bytes::Bytes;
use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{
        IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr, TcpPacket, UdpPacket,
        UdpRepr,
    },
};

pub enum Packet<'a> {
    Tcp {
        source: SocketAddr,
        target: SocketAddr,
        syn: bool,
    },
    Udp {
        source: SocketAddr,
        target: SocketAddr,
        data: &'a [u8],
    },
}

pub fn inspect<'a>(raw: &'a [u8], assigned: &[IpAddr]) -> Option<Packet<'a>> {
    let checksums = ChecksumCapabilities::default();
    let (source, target, protocol, body) = match *raw.first()? >> 4 {
        4 => {
            let header = Ipv4Packet::new_checked(raw).ok()?;
            let repr = Ipv4Repr::parse(&header, &checksums).ok()?;
            if header.more_frags() || header.frag_offset() != 0 {
                return None;
            }
            (
                IpAddress::Ipv4(repr.src_addr),
                IpAddress::Ipv4(repr.dst_addr),
                repr.next_header,
                raw.get(usize::from(header.header_len())..usize::from(header.total_len()))?,
            )
        }
        6 => {
            let header = Ipv6Packet::new_checked(raw).ok()?;
            let repr = Ipv6Repr::parse(&header).ok()?;
            (
                IpAddress::Ipv6(repr.src_addr),
                IpAddress::Ipv6(repr.dst_addr),
                repr.next_header,
                raw.get(40..40 + repr.payload_len)?,
            )
        }
        _ => return None,
    };
    let source_ip = IpAddr::from(source);
    let target_ip = IpAddr::from(target);
    if !assigned.contains(&source_ip)
        || target_ip.is_unspecified()
        || target_ip.is_multicast()
        || target_ip == IpAddr::V4(Ipv4Addr::BROADCAST)
        || assigned.contains(&target_ip)
    {
        return None;
    }
    match protocol {
        IpProtocol::Tcp => {
            let packet = TcpPacket::new_checked(body).ok()?;
            if packet.src_port() == 0 || packet.dst_port() == 0 {
                return None;
            }
            if packet.syn() && !packet.ack() && !packet.verify_checksum(&source, &target) {
                return None;
            }
            Some(Packet::Tcp {
                source: SocketAddr::new(source_ip, packet.src_port()),
                target: SocketAddr::new(target_ip, packet.dst_port()),
                syn: packet.syn() && !packet.ack(),
            })
        }
        IpProtocol::Udp => {
            let packet = UdpPacket::new_checked(body).ok()?;
            let repr = UdpRepr::parse(&packet, &source, &target, &checksums).ok()?;
            Some(Packet::Udp {
                source: SocketAddr::new(source_ip, repr.src_port),
                target: SocketAddr::new(target_ip, repr.dst_port),
                data: body.get(8..usize::from(packet.len()))?,
            })
        }
        _ => None,
    }
}

pub fn udp_reply(source: SocketAddr, target: SocketAddr, data: &[u8], mtu: usize) -> Option<Bytes> {
    let length = 8 + data.len();
    let checksums = ChecksumCapabilities::default();
    let mut packet = match (source.ip(), target.ip()) {
        (IpAddr::V4(src_addr), IpAddr::V4(dst_addr)) if 20 + length <= mtu => {
            let header = Ipv4Repr {
                src_addr,
                dst_addr,
                next_header: IpProtocol::Udp,
                payload_len: length,
                hop_limit: 64,
            };
            let mut packet = vec![0; 20 + length];
            header.emit(
                &mut Ipv4Packet::new_unchecked(packet.as_mut_slice()),
                &checksums,
            );
            packet
        }
        (IpAddr::V6(src_addr), IpAddr::V6(dst_addr)) if 40 + length <= mtu => {
            let header = Ipv6Repr {
                src_addr,
                dst_addr,
                next_header: IpProtocol::Udp,
                payload_len: length,
                hop_limit: 64,
            };
            let mut packet = vec![0; 40 + length];
            header.emit(&mut Ipv6Packet::new_unchecked(packet.as_mut_slice()));
            packet
        }
        _ => return None,
    };
    let offset = packet.len() - length;
    let udp = UdpRepr {
        src_port: source.port(),
        dst_port: target.port(),
    };
    udp.emit(
        &mut UdpPacket::new_unchecked(&mut packet[offset..]),
        &source.ip().into(),
        &target.ip().into(),
        data.len(),
        |out| out.copy_from_slice(data),
        &checksums,
    );
    Some(packet.into())
}
