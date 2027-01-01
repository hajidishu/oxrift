use anyhow::{Result, ensure};
use core_foundation::{
    array::CFArray,
    base::{CFType, TCFType},
    dictionary::CFDictionary,
    number::CFNumber,
    string::CFString,
};
use proxy_config::Tun;
use std::{ffi::c_void, ptr::null, sync::Arc};
use tun_rs::AsyncDevice;

type Ref = *const c_void;
#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCopyValue(store: Ref, key: Ref) -> Ref;
    fn SCDynamicStoreCreate(allocator: Ref, name: Ref, callback: Ref, context: Ref) -> Ref;
    fn SCDynamicStoreAddTemporaryValue(store: Ref, key: Ref, value: Ref) -> u8;
}

pub(super) fn primary(family: &str) -> Option<String> {
    let key = CFString::new(&format!("State:/Network/Global/{family}"));
    let raw = unsafe { SCDynamicStoreCopyValue(null(), key.as_CFTypeRef()) };
    if raw.is_null() {
        return None;
    }
    let value = unsafe { CFType::wrap_under_create_rule(raw) };
    if !value.instance_of::<CFDictionary>() {
        return None;
    }
    let dict = unsafe { CFDictionary::<CFString, CFType>::wrap_under_get_rule(raw.cast()) };
    dict.find(CFString::new("PrimaryInterface"))?
        .downcast::<CFString>()
        .map(|s| s.to_string())
}

// The temporary resolver disappears when its session closes, even on process exit.
pub(in crate::runtime::tun) struct NativeDns(Ref);
// No callbacks or concurrent operations. The sole owner releases the session on drop.
unsafe impl Send for NativeDns {}
unsafe impl Sync for NativeDns {}
impl Drop for NativeDns {
    fn drop(&mut self) {
        drop(unsafe { CFType::wrap_under_create_rule(self.0) });
    }
}
impl NativeDns {
    pub(in crate::runtime::tun) fn enable(
        device: Arc<AsyncDevice>,
        settings: &Tun,
    ) -> Result<Self> {
        let name = CFString::new("Oxrift");
        let raw = unsafe { SCDynamicStoreCreate(null(), name.as_CFTypeRef(), null(), null()) };
        ensure!(!raw.is_null(), "open macOS DNS session");
        let session = Self(raw);
        let key = CFString::new(&format!(
            "State:/Network/Service/Oxrift-{}/DNS",
            device.name()?
        ));
        let servers = settings
            .dns_addresses()
            .iter()
            .map(|a| CFString::new(&a.to_string()))
            .collect::<Vec<_>>();
        let dict = CFDictionary::from_CFType_pairs(&[
            (
                CFString::new("ServerAddresses"),
                CFArray::from_CFTypes(&servers).as_CFType(),
            ),
            (
                CFString::new("SupplementalMatchDomains"),
                CFArray::from_CFTypes(&[CFString::new("")]).as_CFType(),
            ),
            (
                CFString::new("SearchOrder"),
                CFNumber::from(1i32).as_CFType(),
            ),
        ]);
        ensure!(
            unsafe {
                SCDynamicStoreAddTemporaryValue(raw, key.as_CFTypeRef(), dict.as_CFTypeRef())
            } != 0,
            "install temporary TUN DNS"
        );
        Ok(session)
    }
}
