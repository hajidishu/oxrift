use super::{
    Server, lc,
    packet::{Pair, Secret},
};
use quinn_proto::{
    ConnectionId, Side, TransportError, TransportErrorCode,
    crypto::{
        self, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, UnsupportedVersion,
    },
    transport_parameters::TransportParameters,
};
use std::{
    any::Any,
    ffi::CStr,
    io::Cursor,
    ptr,
    sync::{Arc, Mutex},
};

pub fn configure(
    config: &mut quinn::ServerConfig,
    keys: &super::Keys,
    identity: Arc<super::LiveCertificate>,
) -> anyhow::Result<()> {
    let server = Server::new(keys, identity, vec![b"h3".to_vec()])?;
    config.crypto = Arc::new(Config {
        base: config.crypto.clone(),
        server,
    });
    Ok(())
}

struct Config {
    base: Arc<dyn crypto::ServerConfig>,
    server: Arc<Server>,
}

impl crypto::ServerConfig for Config {
    fn initial_keys(&self, version: u32, cid: &ConnectionId) -> Result<Keys, UnsupportedVersion> {
        self.base.initial_keys(version, cid)
    }
    fn retry_tag(&self, version: u32, cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.base.retry_tag(version, cid, packet)
    }
    fn start_session(
        self: Arc<Self>,
        _: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        let mut encoded = Vec::new();
        params.write(&mut encoded);
        let state = Arc::new(Mutex::new(Flights::default()));
        let ssl = unsafe {
            let ssl = lc::SSL_new(self.server.context);
            if !ssl.is_null() {
                lc::SSL_set_accept_state(ssl);
                if lc::SSL_set_ex_data(ssl, 0, Arc::as_ptr(&state).cast_mut().cast()) != 1
                    || lc::SSL_set_quic_method(ssl, &METHOD) != 1
                    || lc::SSL_set_quic_transport_params(ssl, encoded.as_ptr(), encoded.len()) != 1
                {
                    lc::SSL_free(ssl);
                    ptr::null_mut()
                } else {
                    ssl
                }
            } else {
                ssl
            }
        };
        Box::new(Session {
            handle: Mutex::new(Handle(ssl)),
            state,
            config: self,
            complete: false,
            announced: false,
        })
    }
}

// AWS-LC calls the methods synchronously inside SSL_do_handshake. The shared
// flight queue stays at a fixed address until after SSL_free.
struct Handle(*mut lc::SSL);
unsafe impl Send for Handle {}
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            if !self.0.is_null() {
                lc::SSL_free(self.0)
            }
        }
    }
}
struct Session {
    handle: Mutex<Handle>,
    state: Arc<Mutex<Flights>>,
    config: Arc<Config>,
    complete: bool,
    announced: bool,
}
#[derive(Default)]
struct Flights {
    initial: Vec<u8>,
    handshake: Vec<u8>,
    hs: Pair,
    app: Pair,
    sent_hs: bool,
    sent_app: bool,
    alert: Option<u8>,
}

const HS: lc::ssl_encryption_level_t = lc::ssl_encryption_level_t_ssl_encryption_handshake;
const APP: lc::ssl_encryption_level_t = lc::ssl_encryption_level_t_ssl_encryption_application;

unsafe fn with_state(ssl: *mut lc::SSL, op: impl FnOnce(&mut Flights) -> bool) -> i32 {
    let ptr = unsafe { lc::SSL_get_ex_data(ssl, 0) }.cast::<Mutex<Flights>>();
    let Some(state) = (unsafe { ptr.as_ref() }) else {
        return 0;
    };
    let Ok(mut state) = state.lock() else {
        return 0;
    };
    i32::from(op(&mut state))
}
unsafe extern "C" fn secret<const WRITE: bool>(
    ssl: *mut lc::SSL,
    level: lc::ssl_encryption_level_t,
    cipher: *const lc::SSL_CIPHER,
    data: *const u8,
    len: usize,
) -> i32 {
    unsafe {
        let Some(secret) = Secret::new(
            lc::SSL_CIPHER_get_protocol_id(cipher),
            std::slice::from_raw_parts(data, len),
        ) else {
            return 0;
        };
        with_state(ssl, |state| {
            let keys = match level {
                HS => &mut state.hs,
                APP => &mut state.app,
                _ => return false,
            };
            if WRITE {
                keys.write = Some(secret)
            } else {
                keys.read = Some(secret)
            }
            true
        })
    }
}
unsafe extern "C" fn queue(
    ssl: *mut lc::SSL,
    level: lc::ssl_encryption_level_t,
    data: *const u8,
    len: usize,
) -> i32 {
    unsafe {
        with_state(ssl, |state| {
            let out = match level {
                0 => &mut state.initial,
                HS => &mut state.handshake,
                _ => return false,
            };
            if len != 0 {
                out.extend_from_slice(std::slice::from_raw_parts(data, len))
            }
            true
        })
    }
}
unsafe extern "C" fn flush(_: *mut lc::SSL) -> i32 {
    1
}
unsafe extern "C" fn alert(ssl: *mut lc::SSL, _: lc::ssl_encryption_level_t, alert: u8) -> i32 {
    unsafe {
        with_state(ssl, |state| {
            state.alert = Some(alert);
            true
        })
    }
}
static METHOD: lc::ssl_quic_method_st = lc::ssl_quic_method_st {
    set_read_secret: Some(secret::<false>),
    set_write_secret: Some(secret::<true>),
    add_handshake_data: Some(queue),
    flush_flight: Some(flush),
    send_alert: Some(alert),
};

impl crypto::Session for Session {
    fn initial_keys(&self, cid: &ConnectionId, _: Side) -> Keys {
        self.config.base.initial_keys(1, cid).expect("QUIC v1")
    }
    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.announced {
            return None;
        }
        let handle = self.handle.lock().ok()?;
        unsafe {
            let name = lc::SSL_get_servername(handle.0, 0);
            let server_name =
                (!name.is_null()).then(|| CStr::from_ptr(name).to_string_lossy().into_owned());
            Some(Box::new(crypto::rustls::HandshakeData {
                server_name,
                protocol: Some(b"h3".to_vec()),
            }))
        }
    }
    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }
    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }
    fn early_data_accepted(&self) -> Option<bool> {
        Some(false)
    }
    fn is_handshaking(&self) -> bool {
        !self.complete
    }
    fn read_handshake(&mut self, input: &[u8]) -> Result<bool, TransportError> {
        let ssl = self.handle.get_mut().unwrap().0;
        let error = || TransportError {
            code: TransportErrorCode::crypto(self.state.lock().unwrap().alert.unwrap_or(80)),
            frame: None,
            reason: "ECH QUIC handshake failed".into(),
        };
        unsafe {
            if ssl.is_null()
                || lc::SSL_provide_quic_data(
                    ssl,
                    lc::SSL_quic_read_level(ssl),
                    input.as_ptr(),
                    input.len(),
                ) != 1
            {
                return Err(error());
            }
            let ret = lc::SSL_do_handshake(ssl);
            if ret != 1 && lc::SSL_get_error(ssl, ret) != lc::SSL_ERROR_WANT_READ {
                return Err(error());
            }
            self.complete = ret == 1;
            let mut protocol = ptr::null();
            let mut size = 0;
            lc::SSL_get0_alpn_selected(ssl, &mut protocol, &mut size);
            if self.complete && size == 0 {
                return Err(error());
            }
            let ready = !self.announced && size != 0;
            self.announced |= ready;
            Ok(ready)
        }
    }
    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        let handle = self.handle.lock().unwrap();
        if handle.0.is_null() {
            return Ok(None);
        }
        unsafe {
            let mut data = ptr::null();
            let mut len = 0;
            lc::SSL_get_peer_quic_transport_params(handle.0, &mut data, &mut len);
            if data.is_null() {
                return Ok(None);
            }
            let mut reader = Cursor::new(std::slice::from_raw_parts(data, len));
            Ok(Some(TransportParameters::read(Side::Server, &mut reader)?))
        }
    }
    fn write_handshake(&mut self, out: &mut Vec<u8>) -> Option<Keys> {
        let mut state = self.state.lock().unwrap();
        if !state.sent_hs {
            out.append(&mut state.initial);
            state.initial = Vec::new();
            let keys = state.hs.keys()?;
            state.sent_hs = true;
            state.hs = Pair::default();
            return Some(keys);
        }
        out.append(&mut state.handshake);
        state.handshake = Vec::new();
        if state.sent_app {
            return None;
        }
        let keys = state.app.keys()?;
        state.sent_app = true;
        Some(keys)
    }
    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        self.state.lock().unwrap().app.next()
    }
    fn is_valid_retry(&self, _: &ConnectionId, _: &[u8], _: &[u8]) -> bool {
        false
    }
    fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        let handle = self.handle.lock().unwrap();
        if self.complete
            && unsafe {
                lc::SSL_export_keying_material(
                    handle.0,
                    out.as_mut_ptr(),
                    out.len(),
                    label.as_ptr().cast(),
                    label.len(),
                    context.as_ptr(),
                    context.len(),
                    1,
                )
            } == 1
        {
            Ok(())
        } else {
            Err(ExportKeyingMaterialError)
        }
    }
}
