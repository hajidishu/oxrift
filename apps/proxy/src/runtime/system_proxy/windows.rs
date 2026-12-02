use std::{
    env, fs,
    io::{self, Write},
    mem::size_of_val,
    net::SocketAddr,
    path::PathBuf,
    ptr::{null, null_mut},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use windows_sys::Win32::{
    Foundation::GlobalFree,
    Networking::WinInet::{
        INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_PROXY_SETTINGS_CHANGED,
        INTERNET_OPTION_REFRESH, INTERNET_PER_CONN_AUTOCONFIG_URL, INTERNET_PER_CONN_FLAGS,
        INTERNET_PER_CONN_FLAGS_UI, INTERNET_PER_CONN_OPTION_LISTW, INTERNET_PER_CONN_OPTIONW,
        INTERNET_PER_CONN_PROXY_BYPASS, INTERNET_PER_CONN_PROXY_SERVER, InternetQueryOptionW,
        InternetSetOptionW, PROXY_TYPE_DIRECT, PROXY_TYPE_PROXY,
    },
};

pub(in super::super) struct Guard(Option<Session>);

struct Session {
    _lock: fs::File,
    path: PathBuf,
    record: Option<Record>,
}

#[derive(Deserialize, Serialize)]
struct Record {
    previous: Options,
    applied: Options,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
struct Options {
    flags: u32,
    address: Vec<u16>,
    bypass: Vec<u16>,
    pac: Vec<u16>,
}

pub(in super::super) fn apply(address: Option<SocketAddr>) -> Result<Guard> {
    let Some(directory) = env::var_os("LOCALAPPDATA").map(PathBuf::from) else {
        ensure!(
            address.is_none(),
            "cannot locate the Windows user data directory"
        );
        return Ok(Guard(None));
    };
    let directory = directory.join("Oxrift");
    let path = directory.join("system-proxy.json");
    if address.is_none() && !path.try_exists()? {
        return Ok(Guard(None));
    }
    fs::create_dir_all(&directory)?;
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(directory.join("system-proxy.lock"))?;
    if let Err(error) = lock.try_lock() {
        return if address.is_none() {
            Ok(Guard(None))
        } else {
            Err(error).context("another Oxrift instance may own the Windows proxy")
        };
    }
    let record = match fs::read(&path) {
        Ok(bytes) => {
            Some(serde_json::from_slice(&bytes).context("read system proxy recovery record")?)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let mut guard = Guard(Some(Session {
        _lock: lock,
        path,
        record,
    }));
    guard.restore()?;
    if let Some(address) = address {
        let session = guard.0.as_mut().expect("proxy lock acquired");
        let record = Record {
            previous: Options::query()?,
            applied: Options {
                flags: PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
                address: format!("http={address};https={address}")
                    .encode_utf16()
                    .collect(),
                bypass: "localhost;127.*;[::1]".encode_utf16().collect(),
                pac: Vec::new(),
            },
        };
        let mut temporary = tempfile::NamedTempFile::new_in(&directory)?;
        serde_json::to_writer(&mut temporary, &record)?;
        temporary.flush()?;
        temporary.as_file().sync_all()?;
        temporary.persist(&session.path)?;
        session.record = Some(record);
        let applied = &session.record.as_ref().expect("record saved").applied;
        applied.set().context("enable Windows system proxy")?;
        ensure!(
            Options::query()? == *applied,
            "Windows did not retain Oxrift system proxy settings"
        );
        log::info!("Windows system proxy points to {address}");
    }
    Ok(guard)
}

impl Guard {
    pub(in super::super) fn restore(&mut self) -> Result<()> {
        let Some(session) = &mut self.0 else {
            return Ok(());
        };
        let Some(record) = &session.record else {
            return Ok(());
        };
        if Options::query()? == record.applied {
            record
                .previous
                .set()
                .context("restore Windows system proxy")?;
        }
        fs::remove_file(&session.path)?;
        session.record = None;
        Ok(())
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Err(error) = self.restore() {
            log::error!("Windows system proxy recovery: {error:#}");
        }
    }
}

impl Options {
    fn query() -> io::Result<Self> {
        let mut options = entries(INTERNET_PER_CONN_FLAGS_UI);
        let mut list = option_list(&mut options);
        let mut size = size_of_val(&list) as u32;
        // WinINet allocates strings with GlobalAlloc and the caller releases them.
        let success = unsafe {
            InternetQueryOptionW(
                null_mut(),
                INTERNET_OPTION_PER_CONNECTION_OPTION,
                (&raw mut list).cast(),
                &mut size,
            )
        };
        let error = (success == 0).then(io::Error::last_os_error);
        let result = Self {
            flags: unsafe { options[0].Value.dwValue },
            address: take_string(&options[1]),
            bypass: take_string(&options[2]),
            pac: take_string(&options[3]),
        };
        error.map_or(Ok(result), Err)
    }

    fn set(&self) -> io::Result<()> {
        let mut options = entries(INTERNET_PER_CONN_FLAGS);
        let mut strings = [&self.address, &self.bypass, &self.pac].map(|value| {
            let mut value = value.clone();
            value.push(0);
            value
        });
        options[0].Value.dwValue = self.flags;
        for (option, value) in options[1..].iter_mut().zip(&mut strings) {
            option.Value.pszValue = value.as_mut_ptr();
        }
        let list = option_list(&mut options);
        // The per-connection settings and notification calls target the current user.
        unsafe {
            if InternetSetOptionW(
                null_mut(),
                INTERNET_OPTION_PER_CONNECTION_OPTION,
                (&raw const list).cast(),
                size_of_val(&list) as u32,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            for option in [
                INTERNET_OPTION_PROXY_SETTINGS_CHANGED,
                INTERNET_OPTION_REFRESH,
            ] {
                if InternetSetOptionW(null_mut(), option, null(), 0) == 0 {
                    log::warn!(
                        "Windows system proxy notification {option}: {}",
                        io::Error::last_os_error()
                    );
                }
            }
        }
        Ok(())
    }
}

fn entries(flags: u32) -> [INTERNET_PER_CONN_OPTIONW; 4] {
    [
        flags,
        INTERNET_PER_CONN_PROXY_SERVER,
        INTERNET_PER_CONN_PROXY_BYPASS,
        INTERNET_PER_CONN_AUTOCONFIG_URL,
    ]
    .map(|dw_option| INTERNET_PER_CONN_OPTIONW {
        dwOption: dw_option,
        ..Default::default()
    })
}

fn option_list(options: &mut [INTERNET_PER_CONN_OPTIONW]) -> INTERNET_PER_CONN_OPTION_LISTW {
    INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        dwOptionCount: options.len() as u32,
        pOptions: options.as_mut_ptr(),
        ..Default::default()
    }
}

fn take_string(option: &INTERNET_PER_CONN_OPTIONW) -> Vec<u16> {
    unsafe {
        let pointer = option.Value.pszValue;
        if pointer.is_null() {
            return Vec::new();
        }
        let length = (0..)
            .find(|offset| *pointer.add(*offset) == 0)
            .expect("WinINet NUL-terminated string");
        let value = std::slice::from_raw_parts(pointer, length).to_vec();
        GlobalFree(pointer.cast());
        value
    }
}
