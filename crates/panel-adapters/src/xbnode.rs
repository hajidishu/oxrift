mod config;
mod websocket;

pub use websocket::XboardEvent;

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use proxy_config::PanelCertificateFiles;
use proxy_core::users::DeviceCounts;
use reqwest::{Client, Method, Proxy, StatusCode, Url, header};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use tokio::sync::Semaphore;

use crate::{
    Node, Panel, PanelFuture, TrafficError, Update, UserList,
    http::{INLINE_DECODE_LIMIT, read_body},
    node::BaseConfig,
    users::UserResponse,
};

const MACHINE_NODES: &str = "api/v2/server/machine/nodes";
const MACHINE_STATUS: &str = "api/v2/server/machine/status";
const CONFIG: &str = "api/v2/server/config";
const USERS: &str = "api/v2/server/user";
const REPORT: &str = "api/v2/server/report";
const ALIVELIST: &str = "api/v1/server/UniProxy/alivelist";

#[derive(Clone, Copy, Debug)]
pub struct XboardNodeOptions {
    /// Try the Xboard node-mode WebSocket and fall back to polling.
    pub websocket: bool,
    /// Report node CPU, memory, disk and runtime metrics with the node token.
    pub metrics: bool,
    /// Pull global device counts from `/api/v1/server/UniProxy/alivelist`.
    pub device_sync: bool,
}

impl Default for XboardNodeOptions {
    fn default() -> Self {
        Self {
            websocket: true,
            metrics: true,
            device_sync: true,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum XboardAuth {
    Machine(u64),
    Node,
}

impl XboardAuth {
    fn is_node(self) -> bool {
        matches!(self, Self::Node)
    }
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(super) struct HandshakeIntervals {
    pull: Option<u64>,
    push: Option<u64>,
}

#[derive(Default)]
struct HandshakeEntry {
    intervals: HandshakeIntervals,
    changed: bool,
    generation: u64,
}

struct DeviceCache {
    failed: Option<Instant>,
    last: Option<(Instant, Arc<DeviceCounts>)>,
}

pub struct Xboard {
    base: Url,
    auth: XboardAuth,
    token: String,
    certificates: BTreeMap<String, PanelCertificateFiles>,
    client: Client,
    pulls: Semaphore,
    options: XboardNodeOptions,
    handshake: Mutex<HashMap<u64, HandshakeEntry>>,
    devices: Mutex<HashMap<u64, Arc<tokio::sync::Mutex<DeviceCache>>>>,
    device_dirty: Mutex<HashSet<u64>>,
    reported_online: Mutex<HashMap<u64, Vec<u64>>>,
}

pub enum MachineNodes {
    Assigned {
        ids: Vec<u64>,
        pull: Duration,
        push: Duration,
    },
    Revoked,
}

#[derive(Deserialize)]
struct MachineResponse {
    nodes: Vec<MachineNode>,
    base_config: BaseConfig,
}

#[derive(Deserialize)]
struct MachineNode {
    id: u64,
}

#[derive(Deserialize)]
struct AliveList {
    alive: HashMap<u64, usize>,
}

#[derive(Clone, Copy, Serialize)]
pub struct MachineStatus {
    pub cpu: f64,
    pub mem: Usage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap: Option<Usage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk: Option<Usage>,
}

#[derive(Clone, Copy, Serialize, Default)]
pub struct Usage {
    pub total: u64,
    pub used: u64,
}

#[derive(Clone, Copy, Serialize, Default)]
pub struct NodeStatus {
    pub cpu: f64,
    pub mem: Usage,
    pub swap: Usage,
    pub disk: Usage,
}

#[derive(Clone, Serialize, Default)]
pub struct NodeMetrics {
    pub uptime: u64,
    pub active_users: u64,
    pub total_users: u64,
    pub active_connections: u64,
    pub total_connections: u64,
    pub kernel_status: bool,
}

#[derive(Serialize)]
struct Auth<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    machine_id: Option<u64>,
    token: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    node_id: Option<u64>,
}

#[derive(Serialize)]
struct Payload<'a, T> {
    #[serde(flatten)]
    auth: Auth<'a>,
    #[serde(flatten)]
    content: T,
}

#[derive(Serialize)]
struct Traffic<'a> {
    traffic: &'a BTreeMap<u64, [u64; 2]>,
}

#[derive(Serialize)]
struct Online<'a> {
    alive: &'a BTreeMap<u64, Vec<IpAddr>>,
    online: BTreeMap<u64, usize>,
}

#[derive(Serialize)]
struct StatusReport<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<&'a NodeStatus>,
    metrics: &'a NodeMetrics,
}

#[derive(Deserialize)]
struct Acknowledgement {
    data: bool,
}

impl Xboard {
    pub fn new(
        url: &str,
        machine_id: u64,
        token: String,
        certificates: BTreeMap<String, PanelCertificateFiles>,
        proxy: Option<Proxy>,
    ) -> Result<Self> {
        ensure!(machine_id > 0, "Xboard machine ID must be positive");
        Self::build(
            url,
            XboardAuth::Machine(machine_id),
            token,
            certificates,
            proxy,
            XboardNodeOptions::default(),
        )
    }

    pub fn node(
        url: &str,
        token: String,
        certificates: BTreeMap<String, PanelCertificateFiles>,
        proxy: Option<Proxy>,
        options: XboardNodeOptions,
    ) -> Result<Self> {
        Self::build(
            url,
            XboardAuth::Node,
            token,
            certificates,
            proxy,
            options,
        )
    }

    fn build(
        url: &str,
        auth: XboardAuth,
        token: String,
        certificates: BTreeMap<String, PanelCertificateFiles>,
        proxy: Option<Proxy>,
        options: XboardNodeOptions,
    ) -> Result<Self> {
        let base =
            Url::parse(&format!("{}/", url.trim_end_matches('/'))).context("invalid Xboard URL")?;
        ensure!(
            matches!(base.scheme(), "https" | "http") && base.host_str().is_some(),
            "Xboard URL requires HTTP or HTTPS and a host"
        );
        ensure!(
            base.username().is_empty()
                && base.password().is_none()
                && base.query().is_none()
                && base.fragment().is_none(),
            "Xboard URL contains authentication or extra components"
        );
        ensure!(!token.is_empty(), "Xboard token is empty");
        let mut builder = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(10));
        if let Some(proxy) = proxy {
            builder = builder.proxy(proxy);
        }
        Ok(Self {
            base,
            auth,
            token,
            certificates,
            client: builder.build()?,
            pulls: Semaphore::new(16),
            options,
            handshake: Mutex::new(HashMap::new()),
            devices: Mutex::new(HashMap::new()),
            device_dirty: Mutex::default(),
            reported_online: Mutex::default(),
        })
    }

    pub fn url(&self) -> &str {
        self.base.as_str()
    }

    fn auth(&self, node_id: Option<u64>) -> Auth<'_> {
        Auth {
            machine_id: match self.auth {
                XboardAuth::Machine(id) => Some(id),
                XboardAuth::Node => None,
            },
            token: &self.token,
            node_id,
        }
    }

    pub(super) fn set_handshake_intervals(&self, node_id: u64, intervals: HandshakeIntervals) -> bool {
        let mut map = self
            .handshake
            .lock()
            .expect("Xboard handshake settings lock poisoned");
        let entry = map.entry(node_id).or_default();
        if entry.intervals != intervals {
            entry.intervals = intervals;
            entry.changed = true;
            entry.generation = entry.generation.wrapping_add(1);
            return true;
        }
        false
    }

    pub(super) fn handshake_intervals(&self, node_id: u64) -> HandshakeIntervals {
        self.handshake_intervals_with_gen(node_id).0
    }

    fn handshake_intervals_with_gen(&self, node_id: u64) -> (HandshakeIntervals, u64) {
        self.handshake
            .lock()
            .expect("Xboard handshake settings lock poisoned")
            .get(&node_id)
            .map(|entry| (entry.intervals, entry.generation))
            .unwrap_or_default()
    }

    fn has_handshake_change(&self, node_id: u64) -> bool {
        self.handshake
            .lock()
            .expect("Xboard handshake settings lock poisoned")
            .get(&node_id)
            .is_some_and(|entry| entry.changed)
    }

    fn clear_handshake_change(&self, node_id: u64, generation: u64) {
        let mut map = self
            .handshake
            .lock()
            .expect("Xboard handshake settings lock poisoned");
        if let Some(entry) = map.get_mut(&node_id)
            && entry.generation == generation
        {
            entry.changed = false;
        }
    }

    pub(super) fn is_node(&self) -> bool {
        self.auth.is_node()
    }

    pub fn invalidate_devices(&self, node_id: u64) {
        self.device_dirty
            .lock()
            .expect("Xboard device dirty lock poisoned")
            .insert(node_id);
    }

    pub(super) fn machine_id(&self) -> Option<u64> {
        match self.auth {
            XboardAuth::Machine(id) => Some(id),
            XboardAuth::Node => None,
        }
    }

    pub async fn discover(&self) -> Result<MachineNodes> {
        ensure!(
            matches!(self.auth, XboardAuth::Machine(_)),
            "Xboard machine discovery requires machine mode"
        );
        let response = self
            .client
            .post(self.base.join(MACHINE_NODES)?)
            .header(header::ACCEPT, "application/json")
            .json(&self.auth(None))
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        let status = response.status();
        if status == StatusCode::FORBIDDEN {
            #[derive(Deserialize)]
            struct Rejection {
                message: String,
            }
            let rejected = serde_json::from_slice::<Rejection>(&read_body(response).await?);
            if rejected.is_ok_and(|reply| reply.message == "Machine not found or disabled") {
                return Ok(MachineNodes::Revoked);
            }
            anyhow::bail!("Xboard machine discovery HTTP {status}");
        }
        ensure!(
            status == StatusCode::OK,
            "Xboard machine discovery HTTP {status}"
        );
        let value: MachineResponse = decode(response).await.context("Xboard machine node list")?;
        let mut ids = Vec::with_capacity(value.nodes.len());
        let mut seen = HashSet::with_capacity(value.nodes.len());
        for node in value.nodes {
            ensure!(
                node.id > 0 && seen.insert(node.id),
                "Xboard returned an invalid or duplicate node ID"
            );
            ids.push(node.id);
        }
        let interval = |seconds| Duration::from_secs(if seconds == 0 { 60 } else { seconds });
        let pull = interval(value.base_config.pull_interval);
        let push = interval(value.base_config.push_interval);
        let now = tokio::time::Instant::now();
        ensure!(
            now.checked_add(pull).is_some() && now.checked_add(push).is_some(),
            "Xboard machine interval is out of range"
        );
        Ok(MachineNodes::Assigned { ids, pull, push })
    }

    pub async fn machine_status(&self, status: MachineStatus) -> Result<()> {
        ensure!(
            matches!(self.auth, XboardAuth::Machine(_)),
            "Xboard machine status requires machine mode"
        );
        self.post(None, MACHINE_STATUS, status)
            .await
            .map_err(report_error)
    }

    pub async fn node_status(
        &self,
        node_id: u64,
        status: Option<&NodeStatus>,
        metrics: &NodeMetrics,
    ) -> Result<()> {
        ensure!(
            self.auth.is_node(),
            "Xboard node status report requires node mode"
        );
        self.post(
            Some(node_id),
            REPORT,
            StatusReport { status, metrics },
        )
        .await
        .map_err(report_error)
    }

    pub(super) async fn refresh_devices(
        &self,
        id: u64,
        interval: Duration,
    ) -> Result<Arc<DeviceCounts>> {
        let node_cache = {
            let mut map = self.devices.lock().expect("Xboard device cache lock poisoned");
            map.entry(id)
                .or_insert_with(|| {
                    Arc::new(tokio::sync::Mutex::new(DeviceCache {
                        failed: None,
                        last: None,
                    }))
                })
                .clone()
        };
        let mut entry = node_cache.lock().await;
        let dirty = self
            .device_dirty
            .lock()
            .expect("Xboard device dirty lock poisoned")
            .remove(&id);
        if !dirty {
            if let Some((at, counts)) = &entry.last
                && at.elapsed() < interval
            {
                return Ok(counts.clone());
            }
            if entry
                .failed
                .is_some_and(|at| at.elapsed() < interval.min(Duration::from_secs(10)))
            {
                bail!("device list refresh temporarily unavailable");
            }
        }
        let result = self.get::<AliveList>(id, ALIVELIST, None).await;
        let value = match result {
            Ok(Update::Changed { value, .. }) => value,
            Ok(Update::Unchanged) => {
                if dirty {
                    self.invalidate_devices(id);
                }
                bail!("unexpected unchanged device list");
            }
            Err(error) => {
                if dirty {
                    self.invalidate_devices(id);
                }
                entry.failed = Some(Instant::now());
                return Err(error);
            }
        };
        entry.failed = None;
        let lifetime = interval.saturating_mul(3).max(Duration::from_secs(120));
        let counts = Arc::new(DeviceCounts::new(value.alive, lifetime));
        entry.last = Some((Instant::now(), counts.clone()));
        Ok(counts)
    }

    async fn get<T: DeserializeOwned + Send + 'static>(
        &self,
        node: u64,
        path: &str,
        etag: Option<&str>,
    ) -> Result<Update<T>> {
        let _permit = self
            .pulls
            .acquire()
            .await
            .expect("Xboard semaphore is never closed");
        let mut request = self
            .client
            .get(self.base.join(path)?)
            .header(header::ACCEPT, "application/json")
            .query(&self.auth(Some(node)));
        if path == CONFIG {
            request = request.query(crate::routing::FORMATS);
        }
        if let Some(etag) = etag {
            request = request.header(header::IF_NONE_MATCH, etag);
        }
        let response = request.send().await.map_err(reqwest::Error::without_url)?;
        if response.status() == StatusCode::NOT_MODIFIED {
            ensure!(etag.is_some(), "unexpected Xboard 304");
            return Ok(Update::Unchanged);
        }
        ensure!(
            path != CONFIG || response.status() != StatusCode::CONFLICT,
            "Xboard rejected the routing policy for node {node} (HTTP 409); check the node's route assignment"
        );
        ensure!(
            response.status() == StatusCode::OK,
            "Xboard returned HTTP {}",
            response.status()
        );
        let etag = response
            .headers()
            .get(header::ETAG)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        Ok(Update::Changed {
            value: decode(response).await?,
            etag,
        })
    }

    async fn post<T: Serialize>(
        &self,
        node: Option<u64>,
        path: &str,
        content: T,
    ) -> Result<(), TrafficError> {
        let url = self
            .base
            .join(path)
            .map_err(|error| TrafficError::NotApplied(error.into()))?;
        let request = self
            .client
            .request(Method::POST, url)
            .header(header::ACCEPT, "application/json")
            .json(&Payload {
                auth: self.auth(node),
                content,
            })
            .build()
            .map_err(|error| TrafficError::NotApplied(error.without_url().into()))?;
        let response = self.client.execute(request).await.map_err(|error| {
            let before_send = error.is_connect();
            let error = error.without_url().into();
            if before_send {
                TrafficError::NotApplied(error)
            } else {
                TrafficError::Unconfirmed(error)
            }
        })?;
        let status = response.status();
        if status != StatusCode::OK {
            let error = anyhow::anyhow!("Xboard report HTTP {status}");
            return Err(match status {
                StatusCode::BAD_REQUEST
                | StatusCode::UNAUTHORIZED
                | StatusCode::FORBIDDEN
                | StatusCode::NOT_FOUND
                | StatusCode::METHOD_NOT_ALLOWED
                | StatusCode::UNPROCESSABLE_ENTITY => TrafficError::NotApplied(error),
                _ => TrafficError::Unconfirmed(error),
            });
        }
        let reply: Acknowledgement = decode(response).await.map_err(TrafficError::Unconfirmed)?;
        if !reply.data {
            return Err(TrafficError::Unconfirmed(anyhow::anyhow!(
                "Xboard did not acknowledge the report"
            )));
        }
        Ok(())
    }
}

impl Panel for Xboard {
    fn node<'a>(&'a self, id: u64, etag: Option<&'a str>) -> PanelFuture<'a, Update<Node>> {
        Box::pin(async move {
            let force_fresh = self.auth.is_node() && self.has_handshake_change(id);
            let etag = if force_fresh { None } else { etag };
            match self.get::<Value>(id, CONFIG, etag).await? {
                Update::Unchanged => Ok(Update::Unchanged),
                Update::Changed { value, etag } => {
                    if self.auth.is_node() {
                        config::validate_node_fields(&value)?;
                    }
                    let response: config::NodeResponse = serde_json::from_value(value)
                        .map_err(|_| anyhow::anyhow!("invalid Xboard node configuration"))?;
                    let certificate = self.certificates.get(&id.to_string());
                    let mut node = response.decode(certificate, self.auth.is_node()).await?;
                    let (intervals, generation) = self.handshake_intervals_with_gen(id);
                    if let Some(seconds) = intervals.pull {
                        node.pull_interval = Duration::from_secs(seconds);
                    }
                    if let Some(seconds) = intervals.push {
                        node.push_interval = Duration::from_secs(seconds);
                    }
                    if force_fresh {
                        self.clear_handshake_change(id, generation);
                    }
                    Ok(Update::Changed { value: node, etag })
                }
            }
        })
    }

    fn users<'a>(&'a self, id: u64, etag: Option<&'a str>) -> PanelFuture<'a, Update<UserList>> {
        Box::pin(async move {
            match self.get::<UserResponse>(id, USERS, etag).await? {
                Update::Unchanged => Ok(Update::Unchanged),
                Update::Changed { value, etag } => Ok(Update::Changed {
                    value: value.users,
                    etag,
                }),
            }
        })
    }

    fn traffic<'a>(
        &'a self,
        id: u64,
        traffic: &'a BTreeMap<u64, [u64; 2]>,
    ) -> PanelFuture<'a, (), TrafficError> {
        Box::pin(async move { self.post(Some(id), REPORT, Traffic { traffic }).await })
    }

    fn online<'a>(&'a self, id: u64, alive: &'a BTreeMap<u64, Vec<IpAddr>>) -> PanelFuture<'a, ()> {
        Box::pin(async move {
            if !self.auth.is_node() {
                let online = alive.iter().map(|(&uid, ips)| (uid, ips.len())).collect();
                return self
                    .post(Some(id), REPORT, Online { alive, online })
                    .await
                    .map_err(report_error);
            }
            let mut report_alive = alive.clone();
            let mut report_online: BTreeMap<u64, usize> = alive
                .iter()
                .map(|(&uid, ips)| (uid, ips.len()))
                .collect();
            let current: Vec<u64> = alive.keys().copied().collect();
            let mut cleared = false;
            {
                let mut history = self
                    .reported_online
                    .lock()
                    .expect("Xboard online history lock poisoned");
                let previous = history.entry(id).or_default();
                for &uid in previous.iter() {
                    if !report_alive.contains_key(&uid) {
                        report_alive.insert(uid, Vec::new());
                        report_online.insert(uid, 0);
                        cleared = true;
                    }
                }
                // Include current users in the ambiguous-delivery history
                // before POST so a failed/unconfirmed report still retries the
                // offline clear when they disappear later.
                let mut pending = previous.clone();
                pending.extend(current.iter().copied());
                pending.sort_unstable();
                pending.dedup();
                *previous = pending;
            }
            let result = self
                .post(
                    Some(id),
                    REPORT,
                    Online {
                        alive: &report_alive,
                        online: report_online,
                    },
                )
                .await
                .map_err(report_error);
            if result.is_ok() {
                self.reported_online
                    .lock()
                    .expect("Xboard online history lock poisoned")
                    .insert(id, current);
                if cleared {
                    self.invalidate_devices(id);
                }
            }
            result
        })
    }

    fn device_counts(
        &self,
        id: u64,
        interval: Duration,
    ) -> Option<PanelFuture<'_, Arc<DeviceCounts>>> {
        if !self.auth.is_node() || !self.options.device_sync {
            return None;
        }
        Some(Box::pin(self.refresh_devices(id, interval)))
    }

    fn wants_node_status(&self) -> bool {
        self.auth.is_node() && self.options.metrics
    }

    fn node_status<'a>(
        &'a self,
        id: u64,
        status: Option<&'a NodeStatus>,
        metrics: &'a NodeMetrics,
    ) -> PanelFuture<'a, ()> {
        Box::pin(async move { Xboard::node_status(self, id, status, metrics).await })
    }
}

fn report_error(error: TrafficError) -> anyhow::Error {
    match error {
        TrafficError::NotApplied(error) | TrafficError::Unconfirmed(error) => error,
    }
}

async fn decode<T: DeserializeOwned + Send + 'static>(response: reqwest::Response) -> Result<T> {
    let body = read_body(response).await?;
    let large = body.len() > INLINE_DECODE_LIMIT;
    let parse = move || {
        serde_json::from_slice::<T>(&body).map_err(|error| {
            anyhow::anyhow!(
                "invalid Xboard response JSON at line {}, column {}",
                error.line(),
                error.column()
            )
        })
    };
    if large {
        tokio::task::spawn_blocking(parse).await?
    } else {
        parse()
    }
}
