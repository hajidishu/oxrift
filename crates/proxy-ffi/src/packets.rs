use super::HOST;
use oxrift::runtime::gui::PacketPort;
use std::{
    panic::catch_unwind,
    sync::{Arc, RwLock},
};

pub(super) static PORT: RwLock<Option<Arc<PacketPort>>> = RwLock::new(None);

/// # Safety
/// Nonnegative descriptors must remain valid until the function returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxrift_tun(fd: i32) -> i32 {
    catch_unwind(|| {
        let mut guard = HOST.lock().ok()?;
        let host = guard.as_mut()?;
        if fd == -1 {
            return host.control.use_packet_port().ok().map(|_| 1);
        }
        #[cfg(unix)]
        if fd >= 0 {
            let owned = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) }
                .try_clone_to_owned()
                .ok()?;
            return host.control.use_fd(owned).ok().map(|_| 1);
        }
        None
    })
    .ok()
    .flatten()
    .unwrap_or(0)
}
/// # Safety
/// data must be readable for len bytes during this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxrift_packet_write(data: *const u8, len: usize) -> i32 {
    if data.is_null() || len == 0 || len > 9000 {
        return -1;
    }
    catch_unwind(|| {
        let port = PORT.read().ok()?;
        Some(i32::from(
            port.as_ref()?
                .inject(unsafe { std::slice::from_raw_parts(data, len) }),
        ))
    })
    .ok()
    .flatten()
    .unwrap_or(-1)
}
/// # Safety
/// data must be exclusively writable for capacity bytes for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxrift_packet_read(data: *mut u8, capacity: usize) -> i32 {
    if data.is_null() || capacity == 0 {
        return -1;
    }
    catch_unwind(|| {
        let port = PORT.read().ok()?;
        let out = unsafe { std::slice::from_raw_parts_mut(data, capacity.min(9000)) };
        port.as_ref()?.receive(out).ok().map(|size| size as i32)
    })
    .ok()
    .flatten()
    .unwrap_or(-1)
}
