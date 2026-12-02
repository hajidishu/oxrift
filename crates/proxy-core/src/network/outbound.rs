use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicU32, Ordering},
};

use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::{TcpSocket, TcpStream};

static IPV4: AtomicU32 = AtomicU32::new(0);
static IPV6: AtomicU32 = AtomicU32::new(0);

#[cfg(target_os = "linux")]
pub const LINUX_BYPASS_MARK: u32 = 0x4000_0000;

pub struct Bypass;

impl Bypass {
    pub fn set(ipv4: u32, ipv6: u32) -> Self {
        IPV4.store(ipv4, Ordering::Relaxed);
        IPV6.store(ipv6, Ordering::Relaxed);
        Self
    }

    pub fn update(&self, ipv4: u32, ipv6: u32) {
        IPV4.store(ipv4, Ordering::Relaxed);
        IPV6.store(ipv6, Ordering::Relaxed);
    }
}

impl Drop for Bypass {
    fn drop(&mut self) {
        IPV4.store(0, Ordering::Relaxed);
        IPV6.store(0, Ordering::Relaxed);
    }
}

fn route_option(target: IpAddr) -> u32 {
    #[cfg(windows)]
    if target.is_loopback() {
        return 0;
    }
    if target.is_ipv4() { &IPV4 } else { &IPV6 }.load(Ordering::Relaxed)
}

fn bypass(socket: &SockRef<'_>, target: IpAddr) -> io::Result<()> {
    let option = route_option(target);
    if option == 0 {
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    socket.set_mark(option)?;

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, WSAGetLastError, setsockopt,
        };
        if option == u32::MAX {
            return Err(io::ErrorKind::NetworkUnreachable.into());
        }
        let (level, name, value) = if target.is_ipv4() {
            (IPPROTO_IP, IP_UNICAST_IF, option.to_be())
        } else {
            (IPPROTO_IPV6, IPV6_UNICAST_IF, option)
        };
        // IPv4 expects network byte order. IPv6 expects host byte order.
        if unsafe {
            setsockopt(
                socket.as_raw_socket() as usize,
                level,
                name,
                (&raw const value).cast(),
                size_of::<u32>() as i32,
            )
        } != 0
        {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    let _ = socket;

    Ok(())
}

#[cfg(target_os = "linux")]
pub fn mark_socket(socket: &SockRef<'_>, target: IpAddr) -> io::Result<()> {
    bypass(socket, target)
}

pub async fn tcp(target: SocketAddr) -> io::Result<TcpStream> {
    if route_option(target.ip()) == 0 {
        return TcpStream::connect(target).await;
    }
    let socket = if target.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    bypass(&SockRef::from(&socket), target.ip())?;
    socket.connect(target).await
}

pub async fn tcp_any(addresses: &[SocketAddr]) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::AddrNotAvailable, "no outbound addresses");
    for &address in addresses {
        match tcp(address).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

pub async fn tcp_authority(address: &str) -> io::Result<TcpStream> {
    if let Ok(socket) = address.parse::<SocketAddr>() {
        return tcp(socket).await;
    }
    let (host, port) = address
        .rsplit_once(':')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "target requires a port"))?;
    let port = port
        .parse()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    tcp_host(host, port).await
}

pub async fn tcp_host(host: &str, port: u16) -> io::Result<TcpStream> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return tcp(SocketAddr::new(address, port)).await;
    }
    let addresses = crate::dns::system::lookup(host, port)
        .await
        .map_err(io::Error::other)?;
    tcp_any(&addresses).await
}

pub fn udp(bind: SocketAddr, target: IpAddr) -> io::Result<std::net::UdpSocket> {
    if route_option(target) == 0 {
        return std::net::UdpSocket::bind(bind);
    }
    let socket = Socket::new(Domain::for_address(bind), Type::DGRAM, Some(Protocol::UDP))?;
    bypass(&SockRef::from(&socket), target)?;
    socket.bind(&bind.into())?;
    Ok(socket.into())
}

pub fn udp_async(bind: SocketAddr, target: IpAddr) -> io::Result<tokio::net::UdpSocket> {
    let socket = udp(bind, target)?;
    socket.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(socket)
}
