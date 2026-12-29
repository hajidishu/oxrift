use super::{Facts, Link};
use std::{
    fs,
    io::{BufRead, BufReader},
    net::{IpAddr, SocketAddr},
    os::unix::fs::MetadataExt,
    path::Path,
};

fn address(text: &str) -> Option<IpAddr> {
    let mut bytes = [0u8; 16];
    if !matches!(text.len(), 8 | 32) || !text.is_ascii() {
        return None;
    }
    for i in (0..text.len()).step_by(8) {
        bytes[i / 2..i / 2 + 4]
            .copy_from_slice(&u32::from_str_radix(&text[i..i + 8], 16).ok()?.to_ne_bytes());
    }
    Some(if text.len() == 8 {
        IpAddr::from(<[u8; 4]>::try_from(&bytes[..4]).ok()?)
    } else {
        IpAddr::from(bytes).to_canonical()
    })
}
fn socket(source: SocketAddr, tcp: bool) -> Option<(u32, u64)> {
    let ip = source.ip().to_canonical();
    let protocol = if tcp { "tcp" } else { "udp" };
    let mut found = None;
    for suffix in ["", "6"] {
        if ip.is_ipv6() && suffix.is_empty() {
            continue;
        }
        let Ok(file) = fs::File::open(format!("/proc/net/{protocol}{suffix}")) else {
            continue;
        };
        for line in BufReader::new(file).lines().skip(1) {
            let line = line.ok()?;
            let mut fields = line.split_ascii_whitespace();
            let (host, port) = fields.nth(1)?.split_once(':')?;
            if u16::from_str_radix(port, 16).ok()? != source.port() {
                continue;
            }
            let addr = address(host)?;
            if addr != ip && (tcp || !addr.is_unspecified()) {
                continue;
            }
            let state = fields.nth(1)?;
            if tcp && state != "01" {
                continue;
            }
            let uid = fields.nth(3)?.parse().ok()?;
            let inode = fields.nth(1)?.parse().ok()?;
            if inode == 0 {
                continue;
            }
            if found.is_some() {
                return None;
            }
            found = Some((uid, inode));
        }
    }
    found
}
pub(super) fn process(source: SocketAddr, tcp: bool) -> Facts {
    let Some((uid, inode)) = socket(source, tcp) else {
        return Facts::default();
    };
    let mut facts = Facts {
        uid: Some(uid),
        ..Default::default()
    };
    let Ok(processes) = fs::read_dir("/proc") else {
        return facts;
    };
    let target = format!("socket:[{inode}]");
    for proc in processes.flatten() {
        if proc.file_name().to_string_lossy().parse::<u32>().is_err()
            || !proc.metadata().is_ok_and(|m| m.uid() == uid)
        {
            continue;
        }
        let dir = proc.path();
        let Ok(files) = fs::read_dir(dir.join("fd")) else {
            continue;
        };
        if files
            .flatten()
            .any(|file| fs::read_link(file.path()).is_ok_and(|link| link == Path::new(&target)))
        {
            facts.path = fs::read_link(dir.join("exe"))
                .ok()
                .and_then(|p| p.into_os_string().into_string().ok());
            #[cfg(target_os = "android")]
            {
                facts.package = fs::read(dir.join("cmdline")).ok().and_then(|v| {
                    std::str::from_utf8(v.split(|b| matches!(b, 0 | b':')).next()?)
                        .ok()
                        .map(str::to_owned)
                });
            }
            break;
        }
    }
    facts
}
fn default_interface(ipv4: bool) -> Option<String> {
    let file = if ipv4 {
        "/proc/net/route"
    } else {
        "/proc/net/ipv6_route"
    };
    fs::read_to_string(file)
        .ok()?
        .lines()
        .filter_map(|line| {
            let f: Vec<_> = line.split_ascii_whitespace().collect();
            if ipv4 {
                if *f.get(1)? != "00000000" || *f.get(7)? != "00000000" {
                    return None;
                }
                Some((f[6].parse::<u32>().ok()?, f[0]))
            } else {
                if *f.get(1)? != "00" || *f.get(9)? == "lo" {
                    return None;
                }
                Some((u32::from_str_radix(f[5], 16).ok()?, f[9]))
            }
        })
        .min_by_key(|(cost, _)| *cost)
        .map(|(_, name)| name.to_owned())
}
pub(super) fn link(ipv4: bool, ssid: bool) -> Option<Link> {
    let name = default_interface(ipv4).or_else(|| default_interface(!ipv4))?;
    let path = Path::new("/sys/class/net").join(&name);
    let kind = if path.join("wireless").exists()
        || path.join("phy80211").exists()
        || name.starts_with("wlan")
    {
        "wifi"
    } else if ["wwan", "rmnet", "ccmni"]
        .iter()
        .any(|s| name.starts_with(s))
    {
        "cellular"
    } else if fs::read_to_string(path.join("type")).is_ok_and(|s| s.trim() == "1") {
        "ethernet"
    } else {
        "other"
    };
    let ssid = if ssid && kind == "wifi" {
        wireless(&name)
    } else {
        None
    };
    Some(Link { name, kind, ssid })
}
fn wireless(name: &str) -> Option<String> {
    for bin in ["/usr/sbin/iwgetid", "/sbin/iwgetid", "/usr/bin/iwgetid"] {
        if let Ok(out) = std::process::Command::new(bin)
            .args([name, "--raw"])
            .output()
            && out.status.success()
        {
            return Some(
                String::from_utf8(out.stdout)
                    .ok()?
                    .trim_end_matches('\n')
                    .to_owned(),
            );
        }
    }
    None
}
