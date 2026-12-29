use super::{Facts, Link};
use std::{
    net::{IpAddr, SocketAddr},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER},
    NetworkManagement::IpHelper::*,
    Networking::WinSock::{AF_INET, AF_INET6},
    System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    },
};

pub(super) fn process(source: SocketAddr, tcp: bool) -> Facts {
    Facts {
        path: owner(source, tcp).and_then(image),
        ..Default::default()
    }
}
fn image(pid: u32) -> Option<String> {
    let mut buf = vec![0u16; 32768];
    let mut len = buf.len() as u32;
    // Only query the executable path. The handle never escapes this block.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok == 0 {
            return None;
        }
    }
    String::from_utf16(&buf[..len as usize]).ok()
}
fn owner(source: SocketAddr, tcp: bool) -> Option<u32> {
    let ip = source.ip().to_canonical();

    let v4 = ip.is_ipv4();
    let family = u32::from(if v4 { AF_INET } else { AF_INET6 });
    let mut words = vec![0u32; 4096];
    for _ in 0..3 {
        let mut bytes = (words.len() * 4) as u32;
        let data = words.as_mut_ptr().cast();
        // The four OWNER_PID table formats have a DWORD count followed by DWORD-aligned rows.
        let status = unsafe {
            if tcp {
                GetExtendedTcpTable(data, &mut bytes, 0, family, TCP_TABLE_OWNER_PID_ALL, 0)
            } else {
                GetExtendedUdpTable(data, &mut bytes, 0, family, UDP_TABLE_OWNER_PID, 0)
            }
        };
        if status == ERROR_INSUFFICIENT_BUFFER && bytes < 32 * 1024 * 1024 {
            words.resize((bytes as usize).div_ceil(4), 0);
            continue;
        }
        if status != 0 {
            return None;
        }
        let mut pid = None;
        macro_rules! scan {
            ($ty:ty,$addr:expr) => {{
                let count = words[0] as usize;
                if count > (words.len() - 1) * 4 / size_of::<$ty>() {
                    return None;
                }
                // Each concrete row is a repr(C) sequence of byte arrays and DWORDs.
                let rows =
                    unsafe { std::slice::from_raw_parts(words[1..].as_ptr().cast::<$ty>(), count) };
                for row in rows {
                    if u16::from_be(row.dwLocalPort as u16) != source.port() {
                        continue;
                    }
                    let addr: IpAddr = ($addr)(row);
                    if addr != ip && (tcp || !addr.is_unspecified()) {
                        continue;
                    }
                    if pid.is_some_and(|p| p != row.dwOwningPid) {
                        return None;
                    }
                    pid = Some(row.dwOwningPid);
                }
            }};
        }
        match (tcp, v4) {
            (true, true) => scan!(MIB_TCPROW_OWNER_PID, |r: &MIB_TCPROW_OWNER_PID| {
                IpAddr::from(r.dwLocalAddr.to_ne_bytes())
            }),
            (true, false) => scan!(MIB_TCP6ROW_OWNER_PID, |r: &MIB_TCP6ROW_OWNER_PID| {
                IpAddr::from(r.ucLocalAddr)
            }),
            (false, true) => scan!(MIB_UDPROW_OWNER_PID, |r: &MIB_UDPROW_OWNER_PID| {
                IpAddr::from(r.dwLocalAddr.to_ne_bytes())
            }),
            (false, false) => scan!(MIB_UDP6ROW_OWNER_PID, |r: &MIB_UDP6ROW_OWNER_PID| {
                IpAddr::from(r.ucLocalAddr)
            }),
        }
        return pid;
    }
    None
}

pub(super) fn link(ipv4: bool, ssid: bool) -> Option<Link> {
    use windows_sys::Win32::Networking::WinSock::SOCKADDR_INET;
    let mut target = SOCKADDR_INET::default();
    let addr: IpAddr = if ipv4 {
        target.Ipv4.sin_family = AF_INET;
        target.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes([1; 4]);
        IpAddr::from([1; 4])
    } else {
        target.Ipv6.sin6_family = AF_INET6;
        let bytes = [
            0x26, 0x06, 0x47, 0, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
        ];
        target.Ipv6.sin6_addr.u.Byte = bytes;
        IpAddr::from(bytes)
    };
    let mut index = crate::network::outbound::route_option(addr);
    // Consult the local routing table only. Under TUN prefer the saved bypass interface.
    if index == 0 && unsafe { GetBestInterfaceEx((&raw const target).cast(), &mut index) } != 0 {
        return None;
    }
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: index,
        ..Default::default()
    };
    if unsafe { GetIfEntry2(&mut row) } != 0 {
        return None;
    }
    let name = String::from_utf16_lossy(&row.Alias[..row.Alias.iter().position(|&v| v == 0)?]);
    let kind = match row.Type {
        IF_TYPE_IEEE80211 => "wifi",
        IF_TYPE_ETHERNET_CSMACD => "ethernet",
        IF_TYPE_WWANPP | IF_TYPE_WWANPP2 => "cellular",
        _ => "other",
    };
    let ssid = if ssid && kind == "wifi" {
        wireless(&row.InterfaceGuid)
    } else {
        None
    };
    Some(Link { name, kind, ssid })
}

// WLAN is an optional component on Windows Server. Resolve it only for SSID rules.
fn wireless(guid: &windows_sys::core::GUID) -> Option<String> {
    use std::ffi::c_void;
    use windows_sys::{
        Win32::{
            Foundation::{FreeLibrary, HANDLE, HMODULE},
            NetworkManagement::WiFi::{
                WLAN_CONNECTION_ATTRIBUTES, wlan_intf_opcode_current_connection,
            },
            System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
        },
        core::{GUID, s, w},
    };
    type Open = unsafe extern "system" fn(u32, *const c_void, *mut u32, *mut HANDLE) -> u32;
    type Query = unsafe extern "system" fn(
        HANDLE,
        *const GUID,
        i32,
        *const c_void,
        *mut u32,
        *mut *mut c_void,
        *mut i32,
    ) -> u32;
    type Free = unsafe extern "system" fn(*const c_void);
    type Close = unsafe extern "system" fn(HANDLE, *const c_void) -> u32;
    struct Library(HMODULE);
    impl Drop for Library {
        fn drop(&mut self) {
            unsafe {
                FreeLibrary(self.0);
            }
        }
    }
    // Signatures follow the Native Wi-Fi API. Release the result before unloading the DLL.
    unsafe {
        let module = LoadLibraryExW(w!("wlanapi.dll"), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if module.is_null() {
            return None;
        }
        let _library = Library(module);
        macro_rules! api {
            ($name:literal,$ty:ty) => {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(GetProcAddress(
                    module,
                    s!($name),
                )?)
            };
        }
        let open = api!("WlanOpenHandle", Open);
        let query = api!("WlanQueryInterface", Query);
        let free = api!("WlanFreeMemory", Free);
        let close = api!("WlanCloseHandle", Close);
        let mut handle = null_mut();
        let mut version = 0;
        if open(2, null(), &mut version, &mut handle) != 0 {
            return None;
        }
        let mut len = 0;
        let mut data = null_mut();
        let code = query(
            handle,
            guid,
            wlan_intf_opcode_current_connection,
            null(),
            &mut len,
            &mut data,
            null_mut(),
        );
        close(handle, null());
        if code != 0 || data.is_null() {
            return None;
        }
        let value = if len as usize >= size_of::<WLAN_CONNECTION_ATTRIBUTES>() {
            let id = &(*data.cast::<WLAN_CONNECTION_ATTRIBUTES>())
                .wlanAssociationAttributes
                .dot11Ssid;
            id.ucSSID
                .get(..id.uSSIDLength as usize)
                .and_then(|b| std::str::from_utf8(b).ok())
                .map(str::to_owned)
        } else {
            None
        };
        free(data);
        value
    }
}
