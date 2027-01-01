use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use uuid::Uuid;

#[derive(Clone, Debug)]
struct Recorded {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Value,
}

struct MockState {
    ports: HashMap<u64, u16>,
    configs: HashMap<u64, Value>,
    users: Option<Value>,
    alivelist_status: u16,
    alivelist_alive: Option<Value>,
    config_etag: String,
    users_etag: String,
    config_502_remaining: usize,
    machine_nodes: Option<Vec<u64>>,
    records: Vec<Recorded>,
    handshakes: usize,
}

impl MockState {
    fn new(ports: HashMap<u64, u16>, config_etag: &str, users_etag: &str) -> Self {
        Self {
            ports,
            configs: HashMap::new(),
            users: None,
            alivelist_status: 200,
            alivelist_alive: None,
            config_etag: config_etag.into(),
            users_etag: users_etag.into(),
            config_502_remaining: 0,
            machine_nodes: None,
            records: Vec::new(),
            handshakes: 0,
        }
    }
    fn node_id(&self, request: &Recorded) -> u64 {
        if let Some(value) = request
            .query
            .get("node_id")
            .and_then(|value| value.parse::<u64>().ok())
        {
            return value;
        }
        request
            .body
            .get("node_id")
            .and_then(Value::as_u64)
            .unwrap_or(0)
    }

    fn count(&self, path: &str, node_id: Option<u64>) -> usize {
        self.records
            .iter()
            .filter(|record| record.path == path)
            .filter(|record| node_id.is_none_or(|id| self.node_id(record) == id))
            .count()
    }
}

async fn start_mock(state: Arc<Mutex<MockState>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let state = state.clone();
            tokio::spawn(async move {
                let _ = handle(stream, state).await;
            });
        }
    });
    format!("http://{addr}")
}

async fn handle(mut stream: TcpStream, state: Arc<Mutex<MockState>>) -> anyhow::Result<()> {
    let request = match read_request(&mut stream).await? {
        Some(request) => request,
        None => return Ok(()),
    };
    let response = {
        let mut state = state.lock().unwrap();
        if request.method == "POST" && request.path == "/api/v2/server/handshake" {
            state.handshakes += 1;
        }
        let node_id = state.node_id(&request);
        state.records.push(request.clone());
        match (request.method.as_str(), request.path.as_str()) {
            ("POST", "/api/v2/server/handshake") => {
                (200, json!({"websocket": {"enabled": false}}), vec![])
            }
            ("POST", "/api/v2/server/machine/nodes") => {
                let nodes: Vec<Value> = state
                    .machine_nodes
                    .clone()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|id| json!({"id": id}))
                    .collect();
                (
                    200,
                    json!({
                        "nodes": nodes,
                        "base_config": {"pull_interval": 1, "push_interval": 1}
                    }),
                    vec![],
                )
            }
            ("POST", "/api/v2/server/machine/status") => (200, json!({"data": true}), vec![]),
            ("GET", "/api/v2/server/config") => {
                if state.config_502_remaining > 0 {
                    state.config_502_remaining -= 1;
                    (502, json!({"message": "bad gateway"}), vec![])
                } else if request
                    .headers
                    .get("if-none-match")
                    .is_some_and(|etag| etag.contains(&state.config_etag))
                {
                    (304, Value::Null, vec![])
                } else {
                    let port = *state.ports.get(&node_id).unwrap_or(&0);
                    let config = state.configs.get(&node_id).cloned().unwrap_or_else(|| json!({
                        "protocol": "vless",
                        "listen_ip": "127.0.0.1",
                        "server_port": port,
                        "network": "tcp",
                        "networkSettings": {},
                        "tls": 0,
                        "flow": "",
                        "base_config": {"pull_interval": 1, "push_interval": 1}
                    }));
                    (
                        200,
                        config,
                        vec![("ETag".into(), format!("\"{}\"", state.config_etag))],
                    )
                }
            }
            ("GET", "/api/v2/server/user" | "/api/v1/server/UniProxy/user") => {
                if request
                    .headers
                    .get("if-none-match")
                    .is_some_and(|etag| etag.contains(&state.users_etag))
                {
                    (304, Value::Null, vec![])
                } else {
                    let users = state.users.clone().unwrap_or_else(|| {
                        json!({"users": [{
                            "id": 7,
                            "uuid": "11111111-2222-4333-8444-555555555555",
                            "speed_limit": 10,
                            "device_limit": 2
                        }]})
                    });
                    (
                        200,
                        users,
                        vec![("ETag".into(), format!("\"{}\"", state.users_etag))],
                    )
                }
            }
            (
                "POST",
                "/api/v2/server/report"
                    | "/api/v1/server/UniProxy/alive"
                    | "/api/v1/server/UniProxy/push",
            ) => (200, json!({"data": true}), vec![]),
            ("GET", "/api/v1/server/UniProxy/alivelist") => {
                if state.alivelist_status != 200 {
                    (state.alivelist_status, json!({"message": "alivelist failed"}), vec![])
                } else {
                    let alive = state
                        .alivelist_alive
                        .clone()
                        .unwrap_or_else(|| json!({"7": 1}));
                    (200, json!({"alive": alive}), vec![])
                }
            }
            _ => (404, json!({"message": "not found"}), vec![]),
        }
    };
    write_response(&mut stream, response.0, response.1, response.2).await
}

async fn write_response(
    stream: &mut TcpStream,
    status: u16,
    body: Value,
    headers: Vec<(String, String)>,
) -> anyhow::Result<()> {
    let payload = if status == 304 { String::new() } else { body.to_string() };
    let mut response = format!(
        "HTTP/1.1 {status} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        if status == 200 { "OK" } else { "Status" },
        payload.len()
    );
    for (name, value) in headers {
        response.push_str(&format!("{name}: {value}\r\n"));
    }
    if !payload.is_empty() {
        response.push_str("Content-Type: application/json\r\n");
    }
    response.push_str("\r\n");
    response.push_str(&payload);
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_request(stream: &mut TcpStream) -> anyhow::Result<Option<Recorded>> {
    let mut buffer = Vec::new();
    let mut temp = [0u8; 4096];
    let head_end;
    loop {
        let read = stream.read(&mut temp).await?;
        if read == 0 {
            return Ok(None);
        }
        buffer.extend_from_slice(&temp[..read]);
        if let Some(index) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            head_end = index;
            break;
        }
    }
    let head = String::from_utf8_lossy(&buffer[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split_whitespace();
    let method = first.next().unwrap_or_default().to_string();
    let target = first.next().unwrap_or_default();
    let (path, query_text) = target.split_once('?').unwrap_or((target, ""));
    let query = parse_query(query_text);
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let length = headers
        .get("content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buffer[head_end + 4..].to_vec();
    while body.len() < length {
        let read = stream.read(&mut temp).await?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&temp[..read]);
    }
    body.truncate(length);
    let body = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or(Value::Null)
    };
    Ok(Some(Recorded {
        method,
        path: path.to_string(),
        query,
        headers,
        body,
    }))
}

fn parse_query(text: &str) -> HashMap<String, String> {
    let mut result = HashMap::new();
    for pair in text.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        result.insert(percent_decode(name), percent_decode(value));
    }
    result
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                output.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                if let Ok(hex) = std::str::from_utf8(&bytes[index + 1..index + 3]) {
                    if let Ok(value) = u8::from_str_radix(hex, 16) {
                        output.push(value);
                        index += 3;
                        continue;
                    }
                }
                output.push(bytes[index]);
                index += 1;
            }
            byte => {
                output.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&output).to_string()
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn wait_until<F>(mut condition: F)
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    while tokio::time::Instant::now() < deadline {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("condition was not met before timeout");
}

async fn wait_tcp(port: u16) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("listener on {port} did not start");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn start_runtime(yaml: &str) -> (oxrift::runtime::Instance, tempfile::TempDir) {
    let _ = proxy_core::security::init_crypto();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("oxrift.yaml");
    std::fs::write(&path, yaml).unwrap();
    let config = proxy_config::load(&path).unwrap();
    let prepared = oxrift::runtime::prepare(config, &path)
        .await
        .expect("prepare runtime");
    let instance = prepared.start().await.expect("start runtime");
    (instance, dir)
}

#[tokio::test]
async fn runtime_node_mode_polls_falls_back_and_filters_disabled_nodes() {
    let port12 = free_port();
    let port13 = free_port();
    let state = Arc::new(Mutex::new(MockState::new(
        HashMap::from([(12, port12), (13, port13)]),
        "config-runtime-1",
        "users-runtime-1",
    )));
    let base = start_mock(state.clone()).await;
    let yaml = format!(
        "schema_version: 2\nremote_configs:\n  xb:\n    interface: xbnode\n    mode: node\n    url: {base}\n    token: \"runtime-secret-token\"\n    node_ids: [12, 13]\n    disabled_node_ids: [13]\n    websocket: true\n    metrics: true\n    device_sync: true\n"
    );
    let (instance, _dir) = start_runtime(&yaml).await;
    {
        let state_check = state.clone();
        wait_until(|| {
            let locked = state_check.lock().unwrap();
            locked.count("/api/v1/server/UniProxy/alivelist", Some(12)) >= 1
                && locked.count("/api/v2/server/report", Some(12)) >= 2
                && locked.count("/api/v2/server/config", Some(12)) >= 2
                && locked.handshakes >= 1
        })
        .await;
    }
    wait_tcp(port12).await;
    assert!(TcpStream::connect(("127.0.0.1", port13)).await.is_err());
    instance.stop().await.expect("stop runtime");
    let locked = state.lock().unwrap();
    assert_eq!(locked.count("/api/v2/server/config", Some(13)), 0);
    assert_eq!(locked.count("/api/v2/server/user", Some(13)), 0);
    assert_eq!(locked.count("/api/v2/server/report", Some(13)), 0);
    let reports: Vec<_> = locked
        .records
        .iter()
        .filter(|record| record.path == "/api/v2/server/report")
        .collect();
    assert!(!reports.is_empty());
    for report in &reports {
        assert_eq!(
            report.body.get("token").and_then(Value::as_str),
            Some("runtime-secret-token")
        );
        assert_eq!(report.body.get("node_id").and_then(Value::as_u64), Some(12));
        assert!(report.body.get("machine_id").is_none());
    }
    assert_eq!(
        locked.handshakes, 1,
        "WS-disabled path must not repeat handshake within the short runtime test window"
    );
    assert!(locked
        .records
        .iter()
        .all(|record| record.path != "/api/v2/server/machine/nodes"));
}

#[tokio::test]
async fn runtime_node_mode_runs_multiple_nodes_independently() {
    let port12 = free_port();
    let port13 = free_port();
    let state = Arc::new(Mutex::new(MockState::new(
        HashMap::from([(12, port12), (13, port13)]),
        "config-runtime-2",
        "users-runtime-2",
    )));
    let base = start_mock(state.clone()).await;
    let yaml = format!(
        "schema_version: 2\nremote_configs:\n  xb:\n    interface: xbnode\n    mode: node\n    url: {base}\n    token: \"runtime-secret-token\"\n    node_ids: [12, 13]\n    websocket: true\n    metrics: true\n    device_sync: true\n"
    );
    let (instance, _dir) = start_runtime(&yaml).await;
    wait_tcp(port12).await;
    wait_tcp(port13).await;
    {
        let state_check = state.clone();
        wait_until(|| {
            let locked = state_check.lock().unwrap();
            [12u64, 13u64].into_iter().all(|id| {
                locked.count("/api/v2/server/config", Some(id)) >= 2
                    && locked.count("/api/v2/server/user", Some(id)) >= 1
                    && locked.count("/api/v2/server/report", Some(id)) >= 2
                    && locked.count("/api/v1/server/UniProxy/alivelist", Some(id)) >= 1
            })
        })
        .await;
    }
    instance.stop().await.expect("stop runtime");
    let locked = state.lock().unwrap();
    for id in [12u64, 13u64] {
        assert_eq!(locked.count("/api/v2/server/config", Some(id)) >= 2, true);
        assert!(locked.count("/api/v2/server/user", Some(id)) >= 1);
        assert!(locked.count("/api/v2/server/report", Some(id)) >= 2);
        assert!(locked.count("/api/v1/server/UniProxy/alivelist", Some(id)) >= 1);
        let reports: Vec<_> = locked
            .records
            .iter()
            .filter(|record| record.path == "/api/v2/server/report")
            .filter(|record| locked.node_id(record) == id)
            .collect();
        for report in reports {
            assert_eq!(
                report.body.get("token").and_then(Value::as_str),
                Some("runtime-secret-token")
            );
            assert!(report.body.get("machine_id").is_none());
            assert_eq!(report.body.get("node_id").and_then(Value::as_u64), Some(id));
        }
    }
    assert!(locked.handshakes >= 2);
}

#[tokio::test]
async fn runtime_node_mode_applies_vless_shadowsocks_hysteria2_and_anytls_configs() {
    let vless_port = free_port();
    let ss_port = free_port();
    let hy2_port = free_port();
    let anytls_port = free_port();
    let mut configs = HashMap::new();
    configs.insert(
        12,
        json!({
            "protocol": "vless",
            "listen_ip": "127.0.0.1",
            "server_port": vless_port,
            "network": "tcp",
            "networkSettings": {},
            "tls": 0,
            "flow": "",
            "base_config": {"pull_interval": 1, "push_interval": 1}
        }),
    );
    configs.insert(
        13,
        json!({
            "protocol": "shadowsocks",
            "listen_ip": "127.0.0.1",
            "server_port": ss_port,
            "cipher": "aes-128-gcm",
            "plugin": "",
            "plugin_opts": "",
            "server_key": null,
            "base_config": {"pull_interval": 1, "push_interval": 1}
        }),
    );
    configs.insert(
        14,
        json!({
            "protocol": "hysteria",
            "listen_ip": "127.0.0.1",
            "server_port": hy2_port,
            "version": 2,
            "host": "example.com",
            "server_name": "example.com",
            "tls_settings": {"server_name": "example.com"},
            "cert_config": {"cert_mode": "self", "domain": "example.com"},
            "up_mbps": 50,
            "down_mbps": 50,
            "obfs": "salamander",
            "obfs-password": "salamander-drill-password",
            "base_config": {"pull_interval": 1, "push_interval": 1}
        }),
    );
    configs.insert(
        15,
        json!({
            "protocol": "anytls",
            "listen_ip": "127.0.0.1",
            "server_port": anytls_port,
            "server_name": "example.com",
            "tls_settings": {"server_name": "example.com"},
            "cert_config": {"cert_mode": "self", "domain": "example.com"},
            "padding_scheme": "stop=8",
            "base_config": {"pull_interval": 1, "push_interval": 1}
        }),
    );
    let mut mock = MockState::new(
        HashMap::from([
            (12, vless_port),
            (13, ss_port),
            (14, hy2_port),
            (15, anytls_port),
        ]),
        "config-runtime-protocols",
        "users-runtime-protocols",
    );
    mock.configs = configs;
    let state = Arc::new(Mutex::new(mock));
    let base = start_mock(state.clone()).await;
    let yaml = format!(
        "schema_version: 2\nremote_configs:\n  xb:\n    interface: xbnode\n    mode: node\n    url: {base}\n    token: \"runtime-secret-token\"\n    node_ids: [12, 13, 14, 15]\n    websocket: false\n    metrics: false\n    device_sync: false\n"
    );
    let (instance, _dir) = start_runtime(&yaml).await;
    wait_tcp(vless_port).await;
    wait_tcp(ss_port).await;
    wait_tcp(anytls_port).await;
    // Hysteria2 is a native UDP listener; binding the same UDP port must fail.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        if std::net::UdpSocket::bind(("127.0.0.1", hy2_port)).is_err() {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("hysteria2 UDP listener was not bound on {hy2_port}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    instance.stop().await.expect("stop runtime");
    let locked = state.lock().unwrap();
    for id in [12u64, 13, 14, 15] {
        assert!(locked.count("/api/v2/server/config", Some(id)) >= 1);
        assert!(locked.count("/api/v2/server/user", Some(id)) >= 1);
    }
}

const UID7_UUID: &str = "11111111-2222-4333-8444-555555555555";
const UID8_UUID: &str = "11111111-2222-4333-8444-666666666666";
const UID9_UUID: &str = "11111111-2222-4333-8444-777777777777";

async fn start_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => {
                            if stream.write_all(&buffer[..read]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

// Establish a real VLESS TCP session through Oxrift's listener without sending
// application payload (so traffic counters stay zero while the session exists).
async fn establish_vless(proxy_port: u16, uuid: Uuid, target_port: u16) -> TcpStream {
    establish_vless_on("127.0.0.1", proxy_port, uuid, target_port).await
}

async fn establish_vless_on(
    host: &str,
    proxy_port: u16,
    uuid: Uuid,
    target_port: u16,
) -> TcpStream {
    let mut stream = TcpStream::connect((host, proxy_port)).await.unwrap();
    let mut request = Vec::new();
    request.push(0); // VLESS version
    request.extend_from_slice(uuid.as_bytes());
    request.push(0); // addons length
    request.push(1); // TCP command
    request.extend_from_slice(&target_port.to_be_bytes());
    request.push(1); // IPv4 destination
    request.extend_from_slice(&[127, 0, 0, 1]);
    stream.write_all(&request).await.unwrap();
    let mut response = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut response))
        .await
        .expect("VLESS response header timed out")
        .expect("VLESS response header missing");
    assert_eq!(response, [0, 0]);
    stream
}

fn reports_for_node(state: &MockState, node_id: u64) -> Vec<Value> {
    state
        .records
        .iter()
        .filter(|record| record.method == "POST" && record.path == "/api/v2/server/report")
        .filter(|record| state.node_id(record) == node_id)
        .map(|record| record.body.clone())
        .collect()
}

fn latest_metrics(state: &MockState, node_id: u64) -> Option<Value> {
    reports_for_node(state, node_id)
        .into_iter()
        .rev()
        .find_map(|body| body.get("metrics").cloned())
}

fn latest_online(state: &MockState, node_id: u64) -> Option<Value> {
    reports_for_node(state, node_id)
        .into_iter()
        .rev()
        .find(|body| body.get("alive").is_some() || body.get("online").is_some())
}

fn has_traffic_report(state: &MockState, node_id: u64) -> bool {
    reports_for_node(state, node_id)
        .iter()
        .any(|body| body.get("traffic").is_some())
}

async fn wait_metrics<F>(state: &Arc<Mutex<MockState>>, node_id: u64, mut predicate: F)
where
    F: FnMut(&Value) -> bool,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        {
            let locked = state.lock().unwrap();
            if latest_metrics(&locked, node_id).is_some_and(|metrics| predicate(&metrics)) {
                return;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            let locked = state.lock().unwrap();
            panic!(
                "metrics condition not met for node {node_id}; latest metrics: {:?}",
                latest_metrics(&locked, node_id)
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_online<F>(state: &Arc<Mutex<MockState>>, node_id: u64, mut predicate: F)
where
    F: FnMut(&Value) -> bool,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        {
            let locked = state.lock().unwrap();
            if latest_online(&locked, node_id).is_some_and(|report| predicate(&report)) {
                return;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            let locked = state.lock().unwrap();
            panic!(
                "online condition not met for node {node_id}; latest online: {:?}",
                latest_online(&locked, node_id)
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn runtime_unlimited_users_real_connections_report_exact_counts() {
    let _ = proxy_core::security::init_crypto();
    let echo_port = start_echo().await;
    let vless_port = free_port();
    let mut mock = MockState::new(
        HashMap::from([(12, vless_port)]),
        "config-unlimited-1",
        "users-unlimited-1",
    );
    mock.users = Some(json!({"users": [
        {"id": 7, "uuid": UID7_UUID, "speed_limit": 0, "device_limit": null},
        {"id": 8, "uuid": UID8_UUID, "speed_limit": 0},
        {"id": 9, "uuid": UID9_UUID, "speed_limit": 0, "device_limit": 1}
    ]}));
    // Any limited user triggers the alivelist path; 500 must not block
    // unlimited users from connecting or being counted.
    mock.alivelist_status = 500;
    let state = Arc::new(Mutex::new(mock));
    let base = start_mock(state.clone()).await;
    let yaml = format!(
        "schema_version: 2\nremote_configs:\n  xb:\n    interface: xbnode\n    mode: node\n    url: {base}\n    token: \"runtime-secret-token\"\n    node_ids: [12]\n    websocket: true\n    metrics: true\n    device_sync: true\n"
    );
    let (instance, _dir) = start_runtime(&yaml).await;
    wait_tcp(vless_port).await;
    wait_metrics(&state, 12, |metrics| {
        metrics.get("active_users") == Some(&json!(0))
            && metrics.get("total_users") == Some(&json!(3))
            && metrics.get("active_connections") == Some(&json!(0))
            && metrics.get("total_connections") == Some(&json!(0))
            && metrics.get("kernel_status") == Some(&json!(true))
    })
    .await;
    wait_online(&state, 12, |report| {
        report.get("alive") == Some(&json!({})) && report.get("online") == Some(&json!({}))
    })
    .await;
    assert!(!has_traffic_report(&state.lock().unwrap(), 12), "no traffic should be forged before data");

    let uuid7 = Uuid::parse_str(UID7_UUID).unwrap();
    let uuid8 = Uuid::parse_str(UID8_UUID).unwrap();
    // Same UID + same IP + 2 connections -> 1 device, 1 online user, 2 active
    // connections; device_limit null and omitted are unlimited and alivelist
    // failure does not reject them.
    let c1 = establish_vless(vless_port, uuid7, echo_port).await;
    let c2 = establish_vless(vless_port, uuid7, echo_port).await;
    wait_metrics(&state, 12, |metrics| {
        metrics.get("active_users") == Some(&json!(1))
            && metrics.get("active_connections") == Some(&json!(2))
            && metrics.get("total_connections") == Some(&json!(2))
    })
    .await;
    wait_online(&state, 12, |report| {
        report.get("alive") == Some(&json!({"7": ["127.0.0.1"]}))
            && report.get("online") == Some(&json!({"7": 1}))
    })
    .await;
    assert!(!has_traffic_report(&state.lock().unwrap(), 12), "connections without data must not forge traffic");

    // Two UIDs sharing the same IP -> 2 online users, each with one device.
    let c3 = establish_vless(vless_port, uuid8, echo_port).await;
    wait_metrics(&state, 12, |metrics| {
        metrics.get("active_users") == Some(&json!(2))
            && metrics.get("active_connections") == Some(&json!(3))
            && metrics.get("total_connections") == Some(&json!(3))
    })
    .await;
    wait_online(&state, 12, |report| {
        report.get("alive") == Some(&json!({"7": ["127.0.0.1"], "8": ["127.0.0.1"]}))
            && report.get("online") == Some(&json!({"7": 1, "8": 1}))
    })
    .await;

    // Disconnect all -> next report cycle clears users and metrics.
    drop(c1);
    drop(c2);
    drop(c3);
    wait_online(&state, 12, |report| {
        report.get("online") == Some(&json!({"7": 0, "8": 0}))
            && report.get("alive") == Some(&json!({"7": [], "8": []}))
    })
    .await;
    wait_metrics(&state, 12, |metrics| {
        metrics.get("active_users") == Some(&json!(0))
            && metrics.get("active_connections") == Some(&json!(0))
            && metrics.get("total_connections") == Some(&json!(3))
    })
    .await;

    // Reconnect counts as active again.
    let c4 = establish_vless(vless_port, uuid7, echo_port).await;
    wait_metrics(&state, 12, |metrics| {
        metrics.get("active_users") == Some(&json!(1))
            && metrics.get("active_connections") == Some(&json!(1))
            && metrics.get("total_connections") == Some(&json!(4))
    })
    .await;
    drop(c4);
    wait_metrics(&state, 12, |metrics| {
        metrics.get("active_users") == Some(&json!(0))
            && metrics.get("active_connections") == Some(&json!(0))
    })
    .await;

    // Revoking a user from /user closes the session and clears online state.
    let c5 = establish_vless(vless_port, uuid7, echo_port).await;
    wait_metrics(&state, 12, |metrics| metrics.get("active_users") == Some(&json!(1))).await;
    {
        let mut locked = state.lock().unwrap();
        locked.users = Some(json!({"users": [
            {"id": 8, "uuid": UID8_UUID, "speed_limit": 0}
        ]}));
        locked.users_etag = "users-unlimited-2".into();
    }
    wait_online(&state, 12, |report| {
        report.get("online") == Some(&json!({"7": 0}))
            && report.get("alive") == Some(&json!({"7": []}))
    })
    .await;
    wait_metrics(&state, 12, |metrics| {
        metrics.get("active_users") == Some(&json!(0))
            && metrics.get("active_connections") == Some(&json!(0))
            && metrics.get("total_users") == Some(&json!(1))
    })
    .await;
    drop(c5);
    instance.stop().await.expect("stop runtime");
    let locked = state.lock().unwrap();
    assert!(locked.count("/api/v1/server/UniProxy/alivelist", Some(12)) >= 1);
    assert!(locked.handshakes >= 1, "WS-disabled fallback still polls REST");
}

#[tokio::test]
async fn runtime_apply_failure_with_live_listener_keeps_online_and_healthy() {
    let _ = proxy_core::security::init_crypto();
    let echo_port = start_echo().await;
    let vless_port = free_port();
    let state = Arc::new(Mutex::new(MockState::new(
        HashMap::from([(12, vless_port)]),
        "config-health-1",
        "users-health-1",
    )));
    let base = start_mock(state.clone()).await;
    let yaml = format!(
        "schema_version: 2\nremote_configs:\n  xb:\n    interface: xbnode\n    mode: node\n    url: {base}\n    token: \"runtime-secret-token\"\n    node_ids: [12]\n    websocket: false\n    metrics: true\n    device_sync: true\n"
    );
    let (instance, _dir) = start_runtime(&yaml).await;
    wait_tcp(vless_port).await;
    wait_metrics(&state, 12, |metrics| metrics.get("kernel_status") == Some(&json!(true))).await;
    let uuid7 = Uuid::parse_str(UID7_UUID).unwrap();
    let connection = establish_vless(vless_port, uuid7, echo_port).await;
    wait_metrics(&state, 12, |metrics| metrics.get("active_connections") == Some(&json!(1))).await;
    wait_online(&state, 12, |report| {
        report.get("alive") == Some(&json!({"7": ["127.0.0.1"]}))
            && report.get("online") == Some(&json!({"7": 1}))
    })
    .await;

    // Force a config apply failure by moving the node to an occupied port.
    // The previous listener remains alive and serving, so health and online
    // reporting must stay accurate without sending an empty clear.
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();
    let configs_before_fail = {
        let mut locked = state.lock().unwrap();
        locked.configs.insert(
            12,
            json!({
                "protocol": "vless",
                "listen_ip": "127.0.0.1",
                "server_port": occupied_port,
                "network": "tcp",
                "networkSettings": {},
                "tls": 0,
                "flow": "",
                "base_config": {"pull_interval": 1, "push_interval": 1}
            }),
        );
        locked.config_etag = "config-health-failed".into();
        locked.count("/api/v2/server/config", Some(12))
    };
    let reports_before_fail = reports_for_node(&state.lock().unwrap(), 12).len();
    wait_until(|| {
        let locked = state.lock().unwrap();
        locked.count("/api/v2/server/config", Some(12)) >= configs_before_fail + 2
            && reports_for_node(&locked, 12).len() >= reports_before_fail + 4
    })
    .await;

    // Old listener is still alive and accepts a second VLESS connection.
    let connection2 = establish_vless(vless_port, uuid7, echo_port).await;
    wait_metrics(&state, 12, |metrics| {
        metrics.get("kernel_status") == Some(&json!(true))
            && metrics.get("active_users") == Some(&json!(1))
            && metrics.get("active_connections") == Some(&json!(2))
    })
    .await;
    let after_failure = {
        let locked = state.lock().unwrap();
        reports_for_node(&locked, 12)[reports_before_fail..].to_vec()
    };
    assert!(
        after_failure.iter().any(|r| r.get("metrics").is_some()),
        "expected metrics reports after apply failure"
    );
    assert!(
        after_failure.iter().any(|r| r.get("alive").is_some()),
        "expected online reports after apply failure"
    );
    for report in &after_failure {
        if let Some(metrics) = report.get("metrics") {
            assert_eq!(
                metrics.get("kernel_status"),
                Some(&json!(true)),
                "live old listener must keep kernel_status=true: {metrics:?}"
            );
            assert!(
                metrics
                    .get("active_users")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    >= 1,
                "live old listener must keep active_users >= 1: {metrics:?}"
            );
        }
        if let Some(alive) = report.get("alive") {
            assert_eq!(
                alive,
                &json!({"7": ["127.0.0.1"]}),
                "live old listener must not clear online user: {report:?}"
            );
        }
    }
    drop(connection2);
    drop(connection);
    drop(occupied);
    instance.stop().await.expect("stop runtime");
}

#[tokio::test]
async fn runtime_node_mode_config_502_then_304_keeps_online_and_healthy() {
    let _ = proxy_core::security::init_crypto();
    let echo_port = start_echo().await;
    let vless_port = free_port();
    let state = Arc::new(Mutex::new(MockState::new(
        HashMap::from([(12, vless_port)]),
        "config-502-node",
        "users-502-node",
    )));
    let base = start_mock(state.clone()).await;
    let yaml = format!(
        "schema_version: 2\nremote_configs:\n  xb:\n    interface: xbnode\n    mode: node\n    url: {base}\n    token: \"runtime-secret-token\"\n    node_ids: [12]\n    websocket: false\n    metrics: true\n    device_sync: true\n"
    );
    let (instance, _dir) = start_runtime(&yaml).await;
    wait_tcp(vless_port).await;
    let uuid7 = Uuid::parse_str(UID7_UUID).unwrap();
    let c1 = establish_vless(vless_port, uuid7, echo_port).await;
    wait_metrics(&state, 12, |metrics| {
        metrics.get("kernel_status") == Some(&json!(true))
            && metrics.get("active_users") == Some(&json!(1))
            && metrics.get("active_connections") == Some(&json!(1))
    })
    .await;
    wait_online(&state, 12, |report| {
        report.get("alive") == Some(&json!({"7": ["127.0.0.1"]}))
            && report.get("online") == Some(&json!({"7": 1}))
    })
    .await;

    // Inject a single 502 on /config, followed by repeated 304 responses.
    let (configs_before, reports_before) = {
        let mut locked = state.lock().unwrap();
        locked.config_502_remaining = 1;
        (
            locked.count("/api/v2/server/config", Some(12)),
            reports_for_node(&locked, 12).len(),
        )
    };
    wait_until(|| {
        let locked = state.lock().unwrap();
        locked.config_502_remaining == 0
            && locked.count("/api/v2/server/config", Some(12)) >= configs_before + 3
            && reports_for_node(&locked, 12).len() >= reports_before + 4
    })
    .await;

    let c2 = establish_vless(vless_port, uuid7, echo_port).await;
    wait_metrics(&state, 12, |metrics| {
        metrics.get("kernel_status") == Some(&json!(true))
            && metrics.get("active_users") == Some(&json!(1))
            && metrics.get("active_connections") == Some(&json!(2))
    })
    .await;

    let after = {
        let locked = state.lock().unwrap();
        reports_for_node(&locked, 12)[reports_before..].to_vec()
    };
    assert!(after.iter().any(|r| r.get("metrics").is_some()));
    assert!(after.iter().any(|r| r.get("alive").is_some()));
    for report in &after {
        if let Some(metrics) = report.get("metrics") {
            assert_eq!(
                metrics.get("kernel_status"),
                Some(&json!(true)),
                "/config 502 -> 304 must never flip kernel_status false: {metrics:?}"
            );
            assert_eq!(
                metrics.get("active_users"),
                Some(&json!(1)),
                "/config 502 -> 304 must keep active_users=1: {metrics:?}"
            );
            assert!(
                metrics
                    .get("active_connections")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    >= 1,
                "/config 502 -> 304 must keep active_connections >= 1: {metrics:?}"
            );
        }
        if let Some(alive) = report.get("alive") {
            assert_eq!(
                alive,
                &json!({"7": ["127.0.0.1"]}),
                "/config 502 -> 304 must never emit empty clear: {report:?}"
            );
        }
        if let Some(online) = report.get("online") {
            assert_eq!(online, &json!({"7": 1}));
        }
    }
    drop(c2);
    drop(c1);
    instance.stop().await.expect("stop runtime");
}

#[tokio::test]
async fn runtime_machine_mode_config_502_then_304_keeps_online() {
    let _ = proxy_core::security::init_crypto();
    let echo_port = start_echo().await;
    let vless_port = free_port();
    let mut mock = MockState::new(
        HashMap::from([(12, vless_port)]),
        "config-502-machine",
        "users-502-machine",
    );
    mock.machine_nodes = Some(vec![12]);
    let state = Arc::new(Mutex::new(mock));
    let base = start_mock(state.clone()).await;
    let yaml = format!(
        "schema_version: 2\nremote_configs:\n  xb:\n    interface: xbnode\n    mode: machine\n    url: {base}\n    machine_id: 7\n    token: \"machine-secret-token\"\n"
    );
    let (instance, _dir) = start_runtime(&yaml).await;
    wait_tcp(vless_port).await;
    let uuid7 = Uuid::parse_str(UID7_UUID).unwrap();
    let c1 = establish_vless(vless_port, uuid7, echo_port).await;
    wait_online(&state, 12, |report| {
        report.get("alive") == Some(&json!({"7": ["127.0.0.1"]}))
            && report.get("online") == Some(&json!({"7": 1}))
    })
    .await;

    let (configs_before, reports_before) = {
        let mut locked = state.lock().unwrap();
        locked.config_502_remaining = 1;
        (
            locked.count("/api/v2/server/config", Some(12)),
            reports_for_node(&locked, 12).len(),
        )
    };
    wait_until(|| {
        let locked = state.lock().unwrap();
        locked.config_502_remaining == 0
            && locked.count("/api/v2/server/config", Some(12)) >= configs_before + 3
            && reports_for_node(&locked, 12).len() >= reports_before + 2
    })
    .await;
    let after = {
        let locked = state.lock().unwrap();
        reports_for_node(&locked, 12)[reports_before..].to_vec()
    };
    assert!(
        after.iter().any(|r| r.get("alive").is_some()),
        "expected machine-mode online reports after 502 -> 304"
    );
    for report in &after {
        if let Some(alive) = report.get("alive") {
            assert_eq!(
                alive,
                &json!({"7": ["127.0.0.1"]}),
                "machine mode /config 502 -> 304 must not zero alive: {report:?}"
            );
        }
    }
    drop(c1);
    instance.stop().await.expect("stop runtime");
}

#[tokio::test]
async fn runtime_v2node_config_502_then_304_keeps_online() {
    let _ = proxy_core::security::init_crypto();
    let echo_port = start_echo().await;
    let vless_port = free_port();
    let state = Arc::new(Mutex::new(MockState::new(
        HashMap::from([(12, vless_port)]),
        "config-502-v2node",
        "users-502-v2node",
    )));
    let base = start_mock(state.clone()).await;
    let yaml = format!(
        "schema_version: 2\nremote_configs:\n  v2:\n    interface: v2node\n    url: {base}\n    token: \"v2node-secret-token\"\n    node_ids: [12]\n"
    );
    let (instance, _dir) = start_runtime(&yaml).await;
    wait_tcp(vless_port).await;
    let uuid7 = Uuid::parse_str(UID7_UUID).unwrap();
    let c1 = establish_vless(vless_port, uuid7, echo_port).await;
    let v2_alive_reports = |locked: &MockState| -> Vec<Value> {
        locked
            .records
            .iter()
            .filter(|r| r.method == "POST" && r.path == "/api/v1/server/UniProxy/alive")
            .filter(|r| locked.node_id(r) == 12)
            .map(|r| r.body.clone())
            .collect()
    };
    wait_until(|| {
        let locked = state.lock().unwrap();
        v2_alive_reports(&locked)
            .last()
            .is_some_and(|body| body == &json!({"7": ["127.0.0.1_12"]}))
    })
    .await;

    let (configs_before, alive_before) = {
        let mut locked = state.lock().unwrap();
        locked.config_502_remaining = 1;
        (
            locked.count("/api/v2/server/config", Some(12)),
            v2_alive_reports(&locked).len(),
        )
    };
    wait_until(|| {
        let locked = state.lock().unwrap();
        locked.config_502_remaining == 0
            && locked.count("/api/v2/server/config", Some(12)) >= configs_before + 3
            && v2_alive_reports(&locked).len() >= alive_before + 2
    })
    .await;
    let after = {
        let locked = state.lock().unwrap();
        v2_alive_reports(&locked)[alive_before..].to_vec()
    };
    assert!(!after.is_empty());
    for body in &after {
        assert_eq!(
            body,
            &json!({"7": ["127.0.0.1_12"]}),
            "v2node /config 502 -> 304 must not clear online user: {body:?}"
        );
    }
    drop(c1);
    instance.stop().await.expect("stop runtime");
}

#[tokio::test]
async fn runtime_initial_listener_failure_never_reports_healthy() {
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();
    let state = Arc::new(Mutex::new(MockState::new(
        HashMap::from([(12, occupied_port)]),
        "config-bind-fail",
        "users-bind-fail",
    )));
    let base = start_mock(state.clone()).await;
    let yaml = format!(
        "schema_version: 2\nremote_configs:\n  xb:\n    interface: xbnode\n    mode: node\n    url: {base}\n    token: \"runtime-secret-token\"\n    node_ids: [12]\n    websocket: false\n    metrics: true\n    device_sync: true\n"
    );
    let (instance, _dir) = start_runtime(&yaml).await;
    wait_until(|| {
        let locked = state.lock().unwrap();
        let reports = reports_for_node(&locked, 12);
        reports.iter().any(|r| r.get("metrics").is_some())
            && reports.iter().any(|r| r.get("alive").is_some())
    })
    .await;
    instance.stop().await.expect("stop runtime");
    let locked = state.lock().unwrap();
    let reports = reports_for_node(&locked, 12);
    let metrics_reports: Vec<_> = reports.iter().filter_map(|r| r.get("metrics")).collect();
    let online_reports: Vec<_> = reports.iter().filter(|r| r.get("alive").is_some()).collect();
    assert!(
        !metrics_reports.is_empty(),
        "initial bind failure must actively emit metrics reports with kernel_status=false"
    );
    assert!(
        !online_reports.is_empty(),
        "initial bind failure must actively emit empty online reports"
    );
    for metrics in metrics_reports {
        assert_eq!(
            metrics.get("kernel_status"),
            Some(&json!(false)),
            "bind failure must report kernel_status false: {metrics:?}"
        );
        assert_eq!(metrics.get("active_users"), Some(&json!(0)));
        assert_eq!(metrics.get("active_connections"), Some(&json!(0)));
    }
    for report in online_reports {
        if let Some(alive) = report.get("alive").and_then(Value::as_object) {
            for ips in alive.values() {
                assert!(
                    ips.as_array().is_none_or(Vec::is_empty),
                    "bind failure must not report online users: {report:?}"
                );
            }
        }
    }
    drop(occupied);
}

#[tokio::test]
async fn runtime_dual_ip_and_network_switch_report_exact_devices() {
    let _ = proxy_core::security::init_crypto();
    let echo_port = start_echo().await;
    let probe = std::net::TcpListener::bind("[::]:0").expect("dual-stack IPv6 loopback");
    let vless_port = probe.local_addr().unwrap().port();
    drop(probe);
    let mut mock = MockState::new(
        HashMap::from([(12, vless_port)]),
        "config-dual-ip",
        "users-dual-ip",
    );
    mock.configs.insert(
        12,
        json!({
            "protocol": "vless",
            "listen_ip": "::",
            "server_port": vless_port,
            "network": "tcp",
            "networkSettings": {},
            "tls": 0,
            "flow": "",
            "base_config": {"pull_interval": 1, "push_interval": 1}
        }),
    );
    mock.users = Some(json!({"users": [
        {"id": 7, "uuid": UID7_UUID, "speed_limit": 0, "device_limit": 0}
    ]}));
    let state = Arc::new(Mutex::new(mock));
    let base = start_mock(state.clone()).await;
    let yaml = format!(
        "schema_version: 2\nremote_configs:\n  xb:\n    interface: xbnode\n    mode: node\n    url: {base}\n    token: \"runtime-secret-token\"\n    node_ids: [12]\n    websocket: false\n    metrics: true\n    device_sync: false\n"
    );
    let (instance, _dir) = start_runtime(&yaml).await;
    wait_tcp(vless_port).await;
    let uuid7 = Uuid::parse_str(UID7_UUID).unwrap();

    // Connect from 127.0.0.1 and ::1 simultaneously (same UID, 2 distinct IPs, 3 connections).
    let c_v4 = establish_vless_on("127.0.0.1", vless_port, uuid7, echo_port).await;
    let c_v6_a = establish_vless_on("::1", vless_port, uuid7, echo_port).await;
    let c_v6_b = establish_vless_on("::1", vless_port, uuid7, echo_port).await;
    wait_online(&state, 12, |report| {
        let Some(ips) = report.pointer("/alive/7").and_then(Value::as_array) else {
            return false;
        };
        let mut list: Vec<&str> = ips.iter().filter_map(Value::as_str).collect();
        list.sort_unstable();
        list == vec!["127.0.0.1", "::1"] && report.get("online") == Some(&json!({"7": 2}))
    })
    .await;
    wait_metrics(&state, 12, |metrics| {
        metrics.get("active_users") == Some(&json!(1))
            && metrics.get("active_connections") == Some(&json!(3))
    })
    .await;

    // Network switch: close 127.0.0.1; only ::1 remains immediately without stale IPv4.
    drop(c_v4);
    wait_online(&state, 12, |report| {
        report.get("alive") == Some(&json!({"7": ["::1"]}))
            && report.get("online") == Some(&json!({"7": 1}))
    })
    .await;
    wait_metrics(&state, 12, |metrics| {
        metrics.get("active_users") == Some(&json!(1))
            && metrics.get("active_connections") == Some(&json!(2))
    })
    .await;

    // Close remaining IPv6 connections -> clears to 0.
    drop(c_v6_a);
    drop(c_v6_b);
    wait_online(&state, 12, |report| {
        report.get("alive") == Some(&json!({"7": []}))
            && report.get("online") == Some(&json!({"7": 0}))
    })
    .await;
    wait_metrics(&state, 12, |metrics| {
        metrics.get("active_users") == Some(&json!(0))
            && metrics.get("active_connections") == Some(&json!(0))
    })
    .await;
    instance.stop().await.expect("stop runtime");
}

#[tokio::test]
async fn runtime_two_nodes_report_raw_ip_without_node_suffix() {
    let echo_port = start_echo().await;
    let port12 = free_port();
    let port13 = free_port();
    let state = Arc::new(Mutex::new(MockState::new(
        HashMap::from([(12, port12), (13, port13)]),
        "config-raw-ip",
        "users-raw-ip",
    )));
    let base = start_mock(state.clone()).await;
    let yaml = format!(
        "schema_version: 2\nremote_configs:\n  xb:\n    interface: xbnode\n    mode: node\n    url: {base}\n    token: \"runtime-secret-token\"\n    node_ids: [12, 13]\n    websocket: false\n    metrics: false\n    device_sync: true\n"
    );
    let (instance, _dir) = start_runtime(&yaml).await;
    wait_tcp(port12).await;
    wait_tcp(port13).await;
    let uuid = Uuid::parse_str(UID7_UUID).unwrap();
    let c12 = establish_vless(port12, uuid, echo_port).await;
    let c13 = establish_vless(port13, uuid, echo_port).await;
    wait_online(&state, 12, |report| {
        report.get("alive") == Some(&json!({"7": ["127.0.0.1"]}))
            && report.get("online") == Some(&json!({"7": 1}))
    })
    .await;
    wait_online(&state, 13, |report| {
        report.get("alive") == Some(&json!({"7": ["127.0.0.1"]}))
            && report.get("online") == Some(&json!({"7": 1}))
    })
    .await;
    for node_id in [12u64, 13] {
        let locked = state.lock().unwrap();
        let report = latest_online(&locked, node_id).unwrap();
        let ip = report.pointer("/alive/7/0").and_then(Value::as_str).unwrap();
        assert_eq!(ip, "127.0.0.1");
        assert!(!ip.ends_with("_12") && !ip.ends_with("_13"));
    }
    drop(c12);
    drop(c13);
    instance.stop().await.expect("stop runtime");
}
