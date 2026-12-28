//! Server ECH via AWS-LC. Rustls remains the default for other listeners.
mod packet;
mod quic;
mod stream;
pub use quic::configure;

use super::{Certificate, LiveCertificate};
use anyhow::{Context, Result, ensure};
use aws_lc_sys as lc;
use std::{
    ffi::{CStr, c_void},
    ptr,
    sync::Arc,
};

pub struct Keys(*mut lc::SSL_ECH_KEYS);
// Published key sets are immutable and AWS-LC reference-counts them.
unsafe impl Send for Keys {}
unsafe impl Sync for Keys {}
impl Drop for Keys {
    fn drop(&mut self) {
        unsafe { lc::SSL_ECH_KEYS_free(self.0) }
    }
}

impl Keys {
    pub fn new(config: &[u8], secret: &[u8]) -> Result<Self> {
        ensure!(
            config.len() >= 5 && secret.len() == 32,
            "invalid ECH key lengths"
        );
        // AWS-LC parses ECHConfig and checks that the HPKE key matches its public key.
        unsafe {
            let set = lc::SSL_ECH_KEYS_new();
            ensure!(!set.is_null(), "allocate ECH keys");
            let keys = Self(set);
            let key = lc::EVP_HPKE_KEY_new();
            ensure!(!key.is_null(), "allocate ECH private key");
            let ok = lc::EVP_HPKE_KEY_init(
                key,
                lc::EVP_hpke_x25519_hkdf_sha256(),
                secret.as_ptr(),
                secret.len(),
            ) == 1
                && lc::SSL_ECH_KEYS_add(set, 1, config.as_ptr(), config.len(), key) == 1;
            lc::EVP_HPKE_KEY_free(key);
            ensure!(ok, "invalid ECH configuration or mismatched private key");
            Ok(keys)
        }
    }
}

pub(crate) struct Server {
    context: *mut lc::SSL_CTX,
    identity: Arc<LiveCertificate>,
    alpn: Vec<Vec<u8>>,
}
// The context is configured before sharing. Each connection owns a separate SSL.
unsafe impl Send for Server {}
unsafe impl Sync for Server {}
impl Drop for Server {
    fn drop(&mut self) {
        unsafe { lc::SSL_CTX_free(self.context) }
    }
}

impl Server {
    pub(crate) fn new(
        keys: &Keys,
        identity: Arc<LiveCertificate>,
        alpn: Vec<Vec<u8>>,
    ) -> Result<Arc<Self>> {
        unsafe {
            let context = lc::SSL_CTX_new(lc::TLS_server_method());
            ensure!(!context.is_null(), "allocate ECH server context");
            let server = Arc::new(Self {
                context,
                identity,
                alpn,
            });
            ensure!(
                lc::SSL_CTX_set1_ech_keys(context, keys.0) == 1
                    && lc::SSL_CTX_set_min_proto_version(context, 0x0303) == 1,
                "configure ECH server"
            );
            lc::SSL_CTX_set_num_tickets(context, 0);
            lc::SSL_CTX_set_options(context, lc::SSL_OP_NO_TICKET as u32);
            // The stream holds an Arc for the whole lifetime of the callbacks.
            let arg = Arc::as_ptr(&server).cast_mut().cast();
            lc::SSL_CTX_set_cert_cb(context, Some(certificate), arg);
            if !server.alpn.is_empty() {
                lc::SSL_CTX_set_alpn_select_cb(context, Some(select_alpn), arg);
            }
            Ok(server)
        }
    }
}

unsafe extern "C" fn certificate(ssl: *mut lc::SSL, arg: *mut c_void) -> i32 {
    unsafe {
        let server = &*arg.cast::<Server>();
        let sni = lc::SSL_get_servername(ssl, 0);
        let name = if sni.is_null() {
            None
        } else {
            CStr::from_ptr(sni).to_str().ok()
        };
        let Some(cert) = server.identity.select(name) else {
            return 0;
        };
        let Some(identity) = cert.ech.get_or_init(|| Identity::decode(&cert).ok()) else {
            return 0;
        };
        // AWS-LC takes its own references, including across certificate rotation.
        lc::SSL_set_chain_and_key(
            ssl,
            identity.chain.as_ptr(),
            identity.chain.len(),
            identity.key,
            ptr::null(),
        )
    }
}

// Cached per certificate generation, only for listeners using ECH.
pub(super) struct Identity {
    chain: Vec<*mut lc::CRYPTO_BUFFER>,
    key: *mut lc::EVP_PKEY,
}

// Immutable DER buffers and a shared signing key, as for an SSL_CTX.
unsafe impl Send for Identity {}
unsafe impl Sync for Identity {}

impl Drop for Identity {
    fn drop(&mut self) {
        unsafe {
            for &cert in &self.chain {
                lc::CRYPTO_BUFFER_free(cert);
            }
            lc::EVP_PKEY_free(self.key);
        }
    }
}

impl Identity {
    fn decode(cert: &Certificate) -> Result<Self> {
        unsafe {
            let der = cert.private.secret_der();
            let key = lc::d2i_AutoPrivateKey(
                ptr::null_mut(),
                &mut der.as_ptr(),
                der.len().try_into().context("key size")?,
            );
            ensure!(!key.is_null(), "decode ECH certificate key");
            let mut identity = Self {
                key,
                chain: Vec::with_capacity(cert.key.cert.len()),
            };
            for der in &cert.key.cert {
                let buffer = lc::CRYPTO_BUFFER_new(der.as_ptr(), der.len(), ptr::null_mut());
                ensure!(!buffer.is_null(), "allocate ECH certificate");
                identity.chain.push(buffer);
            }
            Ok(identity)
        }
    }
}

unsafe extern "C" fn select_alpn(
    _: *mut lc::SSL,
    out: *mut *const u8,
    len: *mut u8,
    input: *const u8,
    size: u32,
    arg: *mut c_void,
) -> i32 {
    unsafe {
        let server = &*arg.cast::<Server>();
        if input.is_null() {
            return lc::SSL_TLSEXT_ERR_ALERT_FATAL;
        }
        for protocol in &server.alpn {
            let mut list = std::slice::from_raw_parts(input, size as usize);
            while let Some((&n, rest)) = list.split_first() {
                let Some((name, next)) = rest.split_at_checked(n as usize) else {
                    return lc::SSL_TLSEXT_ERR_ALERT_FATAL;
                };
                if name == protocol {
                    *out = name.as_ptr();
                    *len = n;
                    return lc::SSL_TLSEXT_ERR_OK;
                }
                list = next;
            }
        }
        lc::SSL_TLSEXT_ERR_ALERT_FATAL
    }
}
