//! Changes only the Proxies protocol of the primary Ethernet or Wi-Fi service.
use super::Target;
use anyhow::{Context, Result, ensure};
use core_foundation::{
    array::CFArray,
    base::{CFType, TCFType},
    data::CFData,
    dictionary::{CFDictionary, CFMutableDictionary},
    number::CFNumber,
    propertylist::{create_data, create_with_data, kCFPropertyListBinaryFormat_v1_0},
    string::CFString,
};
use serde::{Deserialize, Serialize};
use std::{ffi::c_void, path::PathBuf, ptr::null};

type Ref = *const c_void;
type Dict = CFDictionary<CFString, CFType>;
#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCopyValue(store: Ref, key: Ref) -> Ref;
    fn SCPreferencesCreate(allocator: Ref, name: Ref, id: Ref) -> Ref;
    fn SCPreferencesCreateWithAuthorization(allocator: Ref, name: Ref, id: Ref, auth: Ref) -> Ref;
    fn SCPreferencesLock(prefs: Ref, wait: u8) -> u8;
    fn SCPreferencesUnlock(prefs: Ref) -> u8;
    fn SCPreferencesCommitChanges(prefs: Ref) -> u8;
    fn SCPreferencesApplyChanges(prefs: Ref) -> u8;
    fn SCNetworkServiceCopy(prefs: Ref, id: Ref) -> Ref;
    fn SCNetworkServiceCopyProtocol(service: Ref, kind: Ref) -> Ref;
    fn SCNetworkProtocolGetConfiguration(protocol: Ref) -> Ref;
    fn SCNetworkProtocolSetConfiguration(protocol: Ref, config: Ref) -> u8;
}
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn AuthorizationCreate(rights: Ref, environment: Ref, flags: u32, result: *mut Ref) -> i32;
    fn AuthorizationFree(auth: Ref, flags: u32) -> i32;
}
struct Authorization(Ref);
impl Drop for Authorization {
    fn drop(&mut self) {
        unsafe {
            AuthorizationFree(self.0, 0);
        }
    }
}
struct Lock(Ref);
impl Drop for Lock {
    fn drop(&mut self) {
        unsafe {
            SCPreferencesUnlock(self.0);
        }
    }
}
// All callers pass owned CoreFoundation objects returned by Create or Copy.
unsafe fn owned(raw: Ref) -> Result<CFType> {
    ensure!(!raw.is_null(), "SystemConfiguration object unavailable");
    Ok(unsafe { CFType::wrap_under_create_rule(raw) })
}
fn dict(value: CFType) -> Result<Dict> {
    ensure!(
        value.instance_of::<CFDictionary>(),
        "expected a proxy dictionary"
    );
    Ok(unsafe { Dict::wrap_under_get_rule(value.as_CFTypeRef().cast()) })
}
pub(super) fn directory() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|p| PathBuf::from(p).join("Library/Application Support/Oxrift"))
}
pub(super) fn backend() -> Result<&'static str> {
    Ok("macos")
}
pub(super) fn primary() -> Result<String> {
    for family in ["IPv4", "IPv6"] {
        let key = CFString::new(&format!("State:/Network/Global/{family}"));
        let raw = unsafe { SCDynamicStoreCopyValue(null(), key.as_CFTypeRef()) };
        if raw.is_null() {
            continue;
        }
        let state = dict(unsafe { owned(raw)? })?;
        let get = |key: &str| {
            state
                .find(CFString::new(key))
                .and_then(|v| v.downcast::<CFString>())
                .map(|v| v.to_string())
        };
        if let (Some(interface), Some(id)) = (get("PrimaryInterface"), get("PrimaryService"))
            && interface
                .strip_prefix("en")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        {
            return Ok(id);
        }
    }
    anyhow::bail!("no primary Wi-Fi or Ethernet service")
}
fn protocol(prefs: &CFType, id: &str) -> Result<CFType> {
    unsafe {
        let service = owned(SCNetworkServiceCopy(
            prefs.as_CFTypeRef(),
            CFString::new(id).as_CFTypeRef(),
        ))
        .context("network service unavailable")?;
        owned(SCNetworkServiceCopyProtocol(
            service.as_CFTypeRef(),
            CFString::new("Proxies").as_CFTypeRef(),
        ))
    }
}
fn settings(proto: &CFType) -> Result<Option<Dict>> {
    let raw = unsafe { SCNetworkProtocolGetConfiguration(proto.as_CFTypeRef()) };
    if raw.is_null() {
        return Ok(None);
    }
    dict(unsafe { CFType::wrap_under_get_rule(raw) }).map(Some)
}
fn query(id: &str) -> Result<Option<Dict>> {
    let prefs = unsafe {
        owned(SCPreferencesCreate(
            null(),
            CFString::new("Oxrift").as_CFTypeRef(),
            null(),
        ))?
    };
    settings(&protocol(&prefs, id)?)
}
#[derive(Serialize, Deserialize)]
pub(super) struct Options {
    pub(super) service: String,
    plist: Option<Vec<u8>>,
}
impl Options {
    fn encode(service: &str, value: Option<&Dict>) -> Result<Self> {
        let plist = value
            .map(|d| {
                create_data(d.as_CFTypeRef(), kCFPropertyListBinaryFormat_v1_0)
                    .map(|data| data.bytes().to_vec())
                    .map_err(|e| anyhow::anyhow!("{e:?}"))
            })
            .transpose()?;
        Ok(Self {
            service: service.to_owned(),
            plist,
        })
    }
    fn decode(&self) -> Result<Option<Dict>> {
        self.plist
            .as_deref()
            .map(|data| {
                let (raw, _) = create_with_data(CFData::from_buffer(data), 0)
                    .map_err(|e| anyhow::anyhow!("{e:?}"))?;
                dict(unsafe { owned(raw)? })
            })
            .transpose()
    }
    pub(super) fn pair(target: &Target) -> Result<(Self, Self)> {
        let id = primary()?;
        let previous = query(&id)?;
        let mut config = previous
            .as_ref()
            .map(CFMutableDictionary::from)
            .unwrap_or_else(CFMutableDictionary::new);
        for scheme in ["HTTP", "HTTPS"] {
            config.set(
                CFString::new(&format!("{scheme}Enable")),
                CFNumber::from(1).as_CFType(),
            );
            config.set(
                CFString::new(&format!("{scheme}Proxy")),
                CFString::new(&target.address.ip().to_string()).as_CFType(),
            );
            config.set(
                CFString::new(&format!("{scheme}Port")),
                CFNumber::from(i32::from(target.address.port())).as_CFType(),
            );
        }
        for key in [
            "ProxyAutoConfigEnable",
            "ProxyAutoDiscoveryEnable",
            "SOCKSEnable",
            "ExcludeSimpleHostnames",
        ] {
            config.set(CFString::new(key), CFNumber::from(0).as_CFType());
        }
        let exceptions = target
            .bypass
            .iter()
            .map(|s| CFString::new(s))
            .collect::<Vec<_>>();
        config.set(
            CFString::new("ExceptionsList"),
            CFArray::from_CFTypes(&exceptions).as_CFType(),
        );
        Ok((
            Self::encode(&id, previous.as_ref())?,
            Self::encode(&id, Some(&config.to_immutable()))?,
        ))
    }
    fn same(&self, current: Option<Dict>) -> Result<bool> {
        Ok(self.decode()?.map(|d| d.as_CFType()) == current.map(|d| d.as_CFType()))
    }
    pub(super) fn matches(&self) -> Result<bool> {
        self.same(query(&self.service)?)
    }
    pub(super) fn replace(&self, from: &Self, _rollback: bool) -> Result<()> {
        let mut auth = null();
        // Keep authorization, preferences, lock and configuration alive through apply.
        unsafe {
            ensure!(
                AuthorizationCreate(null(), null(), 0, &mut auth) == 0,
                "cannot request network authorization"
            );
            let auth = Authorization(auth);
            let prefs = owned(SCPreferencesCreateWithAuthorization(
                null(),
                CFString::new("Oxrift").as_CFTypeRef(),
                null(),
                auth.0,
            ))?;
            let p = prefs.as_CFTypeRef();
            ensure!(
                SCPreferencesLock(p, 0) != 0,
                "network preferences busy or authorization denied"
            );
            let _lock = Lock(p);
            let proto = protocol(&prefs, &self.service)?;
            ensure!(
                self.service == from.service && from.same(settings(&proto)?)?,
                "macOS proxy changed during update"
            );
            let value = self.decode()?;
            let ptr = value.as_ref().map_or(null(), TCFType::as_CFTypeRef);
            ensure!(
                SCNetworkProtocolSetConfiguration(proto.as_CFTypeRef(), ptr) != 0
                    && SCPreferencesCommitChanges(p) != 0
                    && SCPreferencesApplyChanges(p) != 0,
                "could not apply macOS proxy preferences"
            );
        }
        Ok(())
    }
}
