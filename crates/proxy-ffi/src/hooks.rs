use proxy_core::network::platform::{self, Platform};
use std::{
    ffi::{CString, c_char},
    net::SocketAddr,
    panic::catch_unwind,
};
type Protect = extern "C" fn(i32) -> i32;
type Owner = extern "C" fn(*const c_char, *const c_char, i32, *mut u8, usize) -> i32;
struct Hooks {
    #[cfg(unix)]
    protect: Option<Protect>,
    owner: Option<Owner>,
}
impl Platform for Hooks {
    #[cfg(unix)]
    fn protect(&self, fd: i32) -> bool {
        self.protect.is_none_or(|protect| protect(fd) == 1)
    }
    fn owner(&self, source: SocketAddr, remote: SocketAddr, tcp: bool) -> Option<(u32, String)> {
        let lookup = self.owner?;
        let source = CString::new(source.to_string()).ok()?;
        let remote = CString::new(remote.to_string()).ok()?;
        let mut package = [0u8; 256];
        let uid = lookup(
            source.as_ptr(),
            remote.as_ptr(),
            if tcp { 6 } else { 17 },
            package.as_mut_ptr(),
            package.len(),
        );
        let end = package.iter().position(|b| *b == 0)?;
        Some((
            uid.try_into().ok()?,
            std::str::from_utf8(&package[..end]).ok()?.to_owned(),
        ))
    }
}
/// # Safety
/// Callbacks must stay valid until replaced or destroyed, be thread-safe and never re-enter the API.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxrift_hooks(protect: Option<Protect>, owner: Option<Owner>) -> i32 {
    catch_unwind(|| {
        let guard = super::HOST.lock().ok()?;
        guard.as_ref()?;
        #[cfg(not(unix))]
        if protect.is_some() {
            return None;
        }
        platform::install(if protect.is_some() || owner.is_some() {
            Some(Box::new(Hooks {
                #[cfg(unix)]
                protect,
                owner,
            }))
        } else {
            None
        });
        Some(1)
    })
    .ok()
    .flatten()
    .unwrap_or(0)
}
