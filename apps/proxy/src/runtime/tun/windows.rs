use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{self, Path},
    ptr::null_mut,
};

use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use proxy_config::Tun;
use proxy_core::network::outbound::Bypass;
use tun_rs::AsyncDevice;
use windows_sys::Win32::{
    Foundation::{ERROR_OBJECT_ALREADY_EXISTS, ERROR_SUCCESS},
    NetworkManagement::IpHelper::{
        CreateIpForwardEntry2, DeleteIpForwardEntry2, FreeMibTable, GetIpForwardTable2,
        GetIpInterfaceEntry, IP_ADDRESS_PREFIX, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
        MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
    },
    Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_INET},
};

pub(super) fn open(settings: &Tun, configured_dll: Option<&Path>) -> Result<AsyncDevice> {
    let dll = match configured_dll {
        Some(path) => path::absolute(path).context("resolve tun.wintun_dll")?,
        None => std::env::current_exe()?.with_file_name("wintun.dll"),
    };
    let metadata = dll
        .metadata()
        .with_context(|| format!("read Wintun DLL {}", dll.display()))?;
    ensure!(
        metadata.is_file(),
        "Wintun DLL path is not a file: {}",
        dll.display()
    );
    let path = dll
        .to_str()
        .with_context(|| format!("Wintun DLL path is not Unicode: {}", dll.display()))?;
    super::builder(settings)
        .wintun_file(path.to_owned())
        .reuse_dev(false)
        .build_async()
        .with_context(|| format!("initialize Wintun with {}", dll.display()))
}

pub(super) struct Routes {
    index: u32,
    installed: Vec<MIB_IPFORWARD_ROW2>,
    bypass: Bypass,
}

impl Routes {
    pub(super) fn install(settings: &Tun, device: &AsyncDevice) -> Result<Self> {
        let index = device.if_index()?;
        let system = snapshot(index)?;
        let (v4, v6) = default_interfaces(&system);
        let mut routes = Self {
            index,
            installed: Vec::new(),
            bypass: Bypass::set(v4, v6),
        };
        for exclude in &settings.route_exclude {
            if !settings
                .addresses
                .iter()
                .any(|address| address.addr().is_ipv4() == exclude.addr().is_ipv4())
            {
                continue;
            }
            let Some(best) = system
                .iter()
                .filter(|(prefix, _, _)| prefix.contains(&exclude.network()))
                .min_by_key(|(prefix, _, metric)| {
                    (std::cmp::Reverse(prefix.prefix_len()), *metric)
                })
            else {
                continue;
            };
            if best.0.prefix_len() < exclude.prefix_len() {
                let mut row = best.1;
                row.DestinationPrefix = prefix(*exclude);
                routes.add(row)?;
            }
        }
        for address in &settings.addresses {
            let defaults = if address.addr().is_ipv4() {
                ["0.0.0.0/1", "128.0.0.0/1"]
            } else {
                ["::/1", "8000::/1"]
            };
            for subnet in defaults {
                let mut row = MIB_IPFORWARD_ROW2::default();
                // IP Helper initializes lifetimes and other required route fields.
                unsafe { InitializeIpForwardEntry(&mut row) };
                row.InterfaceIndex = index;
                row.DestinationPrefix = prefix(subnet.parse()?);
                row.NextHop = inet(if address.addr().is_ipv4() {
                    Ipv4Addr::UNSPECIFIED.into()
                } else {
                    Ipv6Addr::UNSPECIFIED.into()
                });
                row.Metric = 0;
                routes.add(row)?;
            }
        }
        Ok(routes)
    }

    fn add(&mut self, row: MIB_IPFORWARD_ROW2) -> Result<()> {
        let status = unsafe { CreateIpForwardEntry2(&row) };
        if status == ERROR_OBJECT_ALREADY_EXISTS {
            anyhow::bail!("a conflicting Windows TUN route already exists");
        }
        check(status)?;
        self.installed.push(row);
        Ok(())
    }

    pub(super) fn refresh(&self) -> Result<()> {
        let (v4, v6) = default_interfaces(&snapshot(self.index)?);
        self.bypass.update(v4, v6);
        Ok(())
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        for row in self.installed.iter().rev() {
            let status = unsafe { DeleteIpForwardEntry2(row) };
            if let Err(error) = check(status) {
                log::warn!("remove Windows TUN route: {error}");
            }
        }
    }
}

fn check(status: u32) -> std::io::Result<()> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(std::io::Error::from_raw_os_error(status as i32))
    }
}

fn default_interfaces(routes: &[(IpNet, MIB_IPFORWARD_ROW2, u32)]) -> (u32, u32) {
    let best = |ipv4| {
        routes
            .iter()
            .filter(|(net, _, _)| net.addr().is_ipv4() == ipv4 && net.prefix_len() == 0)
            .min_by_key(|(_, _, metric)| *metric)
            .map_or(u32::MAX, |(_, row, _)| row.InterfaceIndex)
    };
    (best(true), best(false))
}

struct RouteTable(*mut MIB_IPFORWARD_TABLE2);

impl Drop for RouteTable {
    fn drop(&mut self) {
        unsafe { FreeMibTable(self.0.cast()) }
    }
}

fn snapshot(exclude: u32) -> Result<Vec<(IpNet, MIB_IPFORWARD_ROW2, u32)>> {
    let mut table = null_mut();
    check(unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) })?;
    let table = RouteTable(table);
    // The system owns an array of NumEntries rows following the table header.
    let rows = unsafe {
        std::slice::from_raw_parts(
            std::ptr::addr_of!((*table.0).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table.0).NumEntries as usize,
        )
    };
    let mut metrics = HashMap::new();
    let mut routes = Vec::new();
    for row in rows
        .iter()
        .copied()
        .filter(|row| row.InterfaceIndex != exclude && row.ValidLifetime != 0)
    {
        let address = address(&row.DestinationPrefix.Prefix)?;
        let family = if address.is_ipv4() { AF_INET } else { AF_INET6 };
        let metric = metrics
            .entry((row.InterfaceIndex, family))
            .or_insert_with(|| {
                let mut iface = MIB_IPINTERFACE_ROW {
                    Family: family,
                    InterfaceIndex: row.InterfaceIndex,
                    ..Default::default()
                };
                let status = unsafe { GetIpInterfaceEntry(&mut iface) };
                (status == ERROR_SUCCESS && iface.Connected).then_some(iface.Metric)
            });
        if let Some(metric) = *metric {
            routes.push((
                IpNet::new(address, row.DestinationPrefix.PrefixLength)?.trunc(),
                row,
                metric.saturating_add(row.Metric),
            ));
        }
    }
    Ok(routes)
}

fn prefix(net: IpNet) -> IP_ADDRESS_PREFIX {
    IP_ADDRESS_PREFIX {
        Prefix: inet(net.network()),
        PrefixLength: net.prefix_len(),
    }
}

fn address(sock: &SOCKADDR_INET) -> Result<IpAddr> {
    use windows_sys::Win32::Networking::WinSock::AF_INET6;
    let ip = unsafe {
        match sock.si_family {
            AF_INET => Ipv4Addr::from(sock.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into(),
            AF_INET6 => Ipv6Addr::from(sock.Ipv6.sin6_addr.u.Byte).into(),
            family => anyhow::bail!("unsupported Windows address family {family}"),
        }
    };
    Ok(ip)
}

fn inet(ip: IpAddr) -> SOCKADDR_INET {
    use windows_sys::Win32::Networking::WinSock::{
        IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
    };
    match ip {
        IpAddr::V4(ip) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(ip.octets()),
                    },
                },
                ..Default::default()
            },
        },
        IpAddr::V6(ip) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: ip.octets() },
                },
                ..Default::default()
            },
        },
    }
}

pub(super) fn system_dns() -> Result<Vec<std::net::SocketAddr>> {
    use std::{net::SocketAddr, ptr::null};
    use windows_sys::Win32::{
        Foundation::ERROR_BUFFER_OVERFLOW,
        NetworkManagement::IpHelper::{GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH},
        Networking::WinSock::SOCKADDR_INET,
    };

    let mut size = 16_u32 * 1024;
    for _ in 0..3 {
        ensure!(
            size <= 4 * 1024 * 1024,
            "Windows DNS interface table is too large"
        );
        let mut storage = vec![0u64; (size as usize).div_ceil(size_of::<u64>())];
        let start = storage.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let status =
            unsafe { GetAdaptersAddresses(u32::from(AF_UNSPEC), 0, null(), start, &mut size) };
        if status == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        check(status)?;
        let mut servers = Vec::new();
        // The adapter and DNS lists point into the system-filled buffer, which remains alive here.
        let mut next = start;
        unsafe {
            while let Some(adapter) = next.as_ref() {
                next = adapter.Next;
                if adapter.OperStatus != 1 {
                    continue;
                }
                let mut dns = adapter.FirstDnsServerAddress;
                while let Some(record) = dns.as_ref() {
                    dns = record.Next;
                    let socket = record.Address.lpSockaddr;
                    if socket.is_null() {
                        continue;
                    }
                    let family = (*socket).sa_family;
                    let minimum = match family {
                        AF_INET => {
                            size_of::<windows_sys::Win32::Networking::WinSock::SOCKADDR_IN>()
                        }
                        AF_INET6 => {
                            size_of::<windows_sys::Win32::Networking::WinSock::SOCKADDR_IN6>()
                        }
                        _ => continue,
                    };
                    if usize::try_from(record.Address.iSockaddrLength).unwrap_or(0) < minimum {
                        continue;
                    }
                    let owned = if family == AF_INET {
                        SOCKADDR_INET {
                            Ipv4: *socket.cast(),
                        }
                    } else {
                        SOCKADDR_INET {
                            Ipv6: *socket.cast(),
                        }
                    };
                    let ip = address(&owned)?;
                    if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() {
                        let mut addr = SocketAddr::new(ip, 53);
                        if let SocketAddr::V6(v6) = &mut addr {
                            v6.set_scope_id(owned.Ipv6.Anonymous.sin6_scope_id);
                        }
                        if !servers.contains(&addr) {
                            servers.push(addr);
                        }
                    }
                }
            }
        }
        servers.truncate(8);
        return Ok(servers);
    }
    anyhow::bail!("Windows DNS interface list did not stabilize")
}

pub(super) struct NativeDns {
    device: std::sync::Arc<AsyncDevice>,
    families: Vec<bool>,
}

impl NativeDns {
    pub(super) fn enable(device: std::sync::Arc<AsyncDevice>, settings: &Tun) -> Result<Self> {
        device.set_metric(5)?;
        let mut guard = Self {
            device,
            families: Vec::with_capacity(2),
        };
        for address in settings.dns_addresses() {
            guard.device.set_dns_servers(&[address])?;
            guard.families.push(address.is_ipv4());
        }
        Ok(guard)
    }
}

impl Drop for NativeDns {
    fn drop(&mut self) {
        for &ipv4 in &self.families {
            if let Err(error) = self.device.clear_dns_servers(ipv4) {
                log::warn!("restore Windows interface DNS: {error}");
            }
        }
    }
}

pub(super) fn validate_networks(pools: &[IpNet]) -> Result<()> {
    for (network, _, _) in snapshot(u32::MAX)? {
        if network.prefix_len() <= 1 {
            continue;
        }
        for pool in pools {
            ensure!(
                !network.contains(&pool.network()) && !pool.contains(&network.network()),
                "TUN or Fake-IP network {pool} overlaps Windows route {network}"
            );
        }
    }
    Ok(())
}
