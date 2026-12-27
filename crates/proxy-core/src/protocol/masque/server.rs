use super::{
    Carrier, authorization,
    capsules::{Capsule, default_routes},
    path,
    stack::{self, MAX_FLOWS, MTU},
    transport::{self, Wire},
};
use crate::{
    Stream,
    network::Stack,
    protocol::ip_tunnel::{Flows, Forward},
};
use anyhow::Result;
use http::{Request, StatusCode};
use proxy_config::{MasqueInbound, Security};
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
    sync::{Arc, Mutex},
};
use tokio::time::{sleep, timeout};

pub struct Server {
    pub http2: bool,
    pub http3: Option<quinn::ServerConfig>,
    path: http::uri::PathAndQuery,
    authorization: http::HeaderValue,
    addresses: Mutex<AddressPool>,
}

impl Server {
    pub fn new(
        settings: MasqueInbound,
        security: &Security,
        base: &Path,
        live: Option<&Arc<crate::security::LiveCertificate>>,
    ) -> Result<Self> {
        let versions = Carrier::inbound(security)?;
        let http3 = if versions.http3 {
            let security = crate::security::tls::with_alpn(security, "h3");
            let mut config = crate::protocol::quic::server_from_security(
                &security,
                base,
                live,
                false,
                proxy_config::Congestion::Cubic,
                false,
            )?;
            config.transport_config(Arc::new(super::quic_transport(false)));
            Some(config)
        } else {
            None
        };
        Ok(Self {
            http2: versions.http2,
            http3,
            path: path(settings.path)?,
            authorization: authorization(&settings.username, &settings.password.read(base)?)?,
            addresses: Mutex::new(AddressPool::default()),
        })
    }

    fn verify(&self, request: &Request<()>) -> StatusCode {
        if request.uri().path_and_query() != Some(&self.path) {
            return StatusCode::NOT_FOUND;
        }
        if !request
            .headers()
            .get(http::header::AUTHORIZATION)
            .is_some_and(|value| {
                let (Some(scheme), Some(credentials)) =
                    (value.as_bytes().get(..6), value.as_bytes().get(6..))
                else {
                    return false;
                };
                scheme.eq_ignore_ascii_case(b"Basic ")
                    && aws_lc_rs::constant_time::verify_slices_are_equal(
                        credentials,
                        &self.authorization.as_bytes()[6..],
                    )
                    .is_ok()
            })
        {
            return StatusCode::UNAUTHORIZED;
        }
        if request.method() != http::Method::CONNECT
            || request
                .headers()
                .get("capsule-protocol")
                .is_none_or(|value| value != "?1")
        {
            return StatusCode::BAD_REQUEST;
        }
        StatusCode::OK
    }

    pub async fn h2(
        &self,
        stream: Stream,
        forward: Forward,
        authenticated: impl FnOnce(),
    ) -> Result<()> {
        let wire = timeout(
            forward.handshake,
            transport::accept_h2(stream, |request| self.verify(request)),
        )
        .await??;
        authenticated();
        self.serve(wire, forward).await
    }

    pub async fn h3(
        &self,
        connection: quinn::Connection,
        forward: Forward,
        authenticated: impl FnOnce(),
    ) -> Result<()> {
        let wire = timeout(
            forward.handshake,
            transport::accept_h3(connection, |request| self.verify(request)),
        )
        .await??;
        authenticated();
        self.serve(wire, forward).await
    }

    async fn serve(&self, wire: Wire, forward: Forward) -> Result<()> {
        let lease = AddressLease::allocate(&self.addresses)?;
        let session = lease.last_octets;
        let [high, low] = session.to_be_bytes();
        let assigned = [
            Ipv4Addr::new(10, 243, high, low).into(),
            Ipv6Addr::new(0xfd43, 0x243, 0, 0, 0, 0, 1, session).into(),
        ];
        let local = [
            Ipv4Addr::new(10, 242, 0, 1).into(),
            Ipv6Addr::new(0xfd43, 0x242, 0, 0, 0, 0, 0, 1).into(),
        ];
        let stack = Stack::new(&local, true, MTU, MAX_FLOWS)?;
        wire.pipe
            .write
            .send(Capsule::Assigned(assigned.to_vec()))
            .await?;
        wire.pipe.write.send(default_routes(&assigned)).await?;
        let result = forward.run(wire, &stack, &assigned).await;
        stack.shutdown();
        result
    }
}

#[derive(Default)]
struct AddressPool {
    next: u16,
    active: HashSet<u16>,
}

struct AddressLease<'a> {
    pool: &'a Mutex<AddressPool>,
    last_octets: u16,
}

impl<'a> AddressLease<'a> {
    fn allocate(pool: &'a Mutex<AddressPool>) -> Result<Self> {
        let mut addresses = pool.lock().expect("MASQUE address pool lock poisoned");
        for _ in 0..u16::MAX - 2 {
            let slot = addresses.next.max(2);
            addresses.next = if slot >= u16::MAX - 1 { 2 } else { slot + 1 };
            if addresses.active.insert(slot) {
                return Ok(Self {
                    pool,
                    last_octets: slot,
                });
            }
        }
        anyhow::bail!("MASQUE tunnel address pool exhausted");
    }
}

impl Drop for AddressLease<'_> {
    fn drop(&mut self) {
        self.pool
            .lock()
            .expect("MASQUE address pool lock poisoned")
            .active
            .remove(&self.last_octets);
    }
}

impl Forward {
    async fn run(self, wire: Wire, stack: &Arc<Stack>, assigned: &[IpAddr]) -> Result<()> {
        let Wire {
            mut pipe,
            mut tasks,
        } = wire;
        let output = pipe.write.clone();
        let mut flows = Flows::new(MTU, move |p| {
            let _ = output.try_send(Capsule::Packet(p));
        });
        let (_, mut wake) = stack.pump(None);
        loop {
            let mut input = None;
            tokio::select! {
                _ = self.stop.cancelled() => return Ok(()),
                _ = stack.update.notified() => {},
                _ = sleep(wake) => {},
                done = tasks.join_next() => {
                    if let Some(done) = done { done??; }
                    return Ok(());
                },
                _ = flows.tasks.join_next(), if !flows.tasks.is_empty() => flows.reap(),
                frame = pipe.read.recv() => match frame {
                    None => return Ok(()),
                    Some(Capsule::Packet(packet)) if packet.len() <= MTU => {
                        input=flows.dispatch(&self,stack,packet,assigned,None);
                    }
                    _ => {}
                },
            }
            let (packets, delay) = stack.pump(input);
            stack::flush(&pipe.write, packets)?;
            wake = delay;
        }
    }
}
