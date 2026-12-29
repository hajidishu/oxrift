use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::{
    io,
    mem::size_of_val,
    ptr::{null, null_mut},
};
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

pub(super) fn backend() -> Result<&'static str> {
    Ok("windows")
}
pub(super) fn directory() -> Option<std::path::PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|p| std::path::PathBuf::from(p).join("Oxrift"))
}
#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
pub(super) struct Options {
    flags: u32,
    address: Vec<u16>,
    bypass: Vec<u16>,
    pac: Vec<u16>,
}

impl Options {
    pub(super) fn pair(target: &super::Target) -> Result<(Self, Self)> {
        let address = target.address;
        let bypass = target
            .bypass
            .iter()
            .map(|v| {
                if v.parse::<std::net::Ipv6Addr>().is_ok() {
                    format!("[{v}]")
                } else {
                    v.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(";");
        Ok((
            Self::query()?,
            Self {
                flags: PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
                address: format!("http={address};https={address}")
                    .encode_utf16()
                    .collect(),
                bypass: bypass.encode_utf16().collect(),
                pac: Vec::new(),
            },
        ))
    }
    pub(super) fn matches(&self) -> Result<bool> {
        Ok(&Self::query()? == self)
    }
    pub(super) fn replace(&self, previous: &Self, _rollback: bool) -> Result<()> {
        anyhow::ensure!(previous.matches()?, "Windows proxy changed during update");
        Ok(self.set()?)
    }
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
