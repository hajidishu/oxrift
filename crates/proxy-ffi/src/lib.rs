//! One host per process. The control thread owns the Tokio runtime.
//! Packet I/O never takes the command lock.
mod hooks;
mod packets;

use oxrift::runtime::gui::Controller;
use std::{
    ffi::{CString, c_char},
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
    sync::{Mutex, Once},
};
use tokio::runtime::Runtime;

struct Host {
    runtime: Runtime,
    control: Controller,
}
static HOST: Mutex<Option<Host>> = Mutex::new(None);

#[unsafe(no_mangle)]
pub extern "C" fn oxrift_init() -> i32 {
    catch_unwind(|| {
        let mut guard = HOST.lock().ok()?;
        if guard.is_some() {
            return None;
        }
        static LOG: Once = Once::new();
        LOG.call_once(|| {
            oxrift::logging::enable_events();
            let _ = oxrift::logging::init(proxy_config::LogLevel::Info);
        });
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .ok()?;
        *guard = Some(Host {
            runtime,
            control: Controller::default(),
        });
        Some(1)
    })
    .ok()
    .flatten()
    .unwrap_or(0)
}

/// # Safety
/// The input must be readable for len bytes until return. Release the result exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxrift_request(data: *const u8, len: usize) -> *mut c_char {
    if data.is_null() || len == 0 || len > 16 * 1024 * 1024 {
        return ptr::null_mut();
    }
    catch_unwind(AssertUnwindSafe(|| {
        let mut guard = HOST.lock().ok()?;
        let Host { runtime, control } = guard.as_mut()?;
        let bytes = unsafe { std::slice::from_raw_parts(data, len) };
        let result = runtime.block_on(control.request(bytes));
        *packets::PORT.write().ok()? = control.packets();
        Some(
            CString::new(serde_json::to_vec(&result).ok()?)
                .ok()?
                .into_raw(),
        )
    }))
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}
/// # Safety
/// Only pass null or an unmodified live string returned by oxrift_request.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxrift_free(data: *mut c_char) {
    if !data.is_null() {
        drop(unsafe { CString::from_raw(data) });
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn oxrift_destroy() -> i32 {
    catch_unwind(|| {
        let mut guard = HOST.lock().ok()?;
        let mut host = guard.take()?;
        *packets::PORT.write().ok()? = None;
        let result = host.runtime.block_on(host.control.stop());
        drop(host);
        proxy_core::network::platform::install(None);
        result.ok().map(|_| 1)
    })
    .ok()
    .flatten()
    .unwrap_or(0)
}
