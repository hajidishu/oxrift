use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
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

pub(super) fn open(settings: &Tun) -> Result<AsyncDevice> {
    let executable = std::env::current_exe()?;
    let dll = executable.with_file_name("wintun.dll");
    ensure!(
        dll.is_file(),
        "place the signed Wintun wintun.dll next to oxrift.exe"
    );
    let path = dll.to_str().context("Wintun path is not Unicode")?;
    Ok(super::builder(settings)
        .wintun_file(path.to_owned())
        .build_async()?)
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
