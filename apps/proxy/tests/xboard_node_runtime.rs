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
    config_etag: String,
    users_etag: String,
    records: Vec<Recorded>,
    handshakes: usize,
}

impl MockState {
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
            ("GET", "/api/v2/server/config") => {
                if request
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
            ("GET", "/api/v2/server/user") => {
                if request
                    .headers
                    .get("if-none-match")
                    .is_some_and(|etag| etag.contains(&state.users_etag))
                {
                    (304, Value::Null, vec![])
                } else {
                    let users = json!({"users": [{
                        "id": 7,
                        "uuid": "11111111-2222-4333-8444-555555555555",
                        "speed_limit": 10,
                        "device_limit": 2
                    }]});
                    (
                        200,
                        users,
                        vec![("ETag".into(), format!("\"{}\"", state.users_etag))],
                    )
                }
            }
            ("POST", "/api/v2/server/report") => (200, json!({"data": true}), vec![]),
            ("GET", "/api/v1/server/UniProxy/alivelist") => {
                (200, json!({"alive": {"7": 1}}), vec![])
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
    let state = Arc::new(Mutex::new(MockState {
        ports: HashMap::from([(12, port12), (13, port13)]),
        configs: HashMap::new(),
        config_etag: "config-runtime-1".into(),
        users_etag: "users-runtime-1".into(),
        records: Vec::new(),
        handshakes: 0,
    }));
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
    assert!(locked
        .records
        .iter()
        .all(|record| record.path != "/api/v2/server/machine/nodes"));
}

#[tokio::test]
async fn runtime_node_mode_runs_multiple_nodes_independently() {
    let port12 = free_port();
    let port13 = free_port();
    let state = Arc::new(Mutex::new(MockState {
        ports: HashMap::from([(12, port12), (13, port13)]),
        configs: HashMap::new(),
        config_etag: "config-runtime-2".into(),
        users_etag: "users-runtime-2".into(),
        records: Vec::new(),
        handshakes: 0,
    }));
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
    let state = Arc::new(Mutex::new(MockState {
        ports: HashMap::from([
            (12, vless_port),
            (13, ss_port),
            (14, hy2_port),
            (15, anytls_port),
        ]),
        configs,
        config_etag: "config-runtime-protocols".into(),
        users_etag: "users-runtime-protocols".into(),
        records: Vec::new(),
        handshakes: 0,
    }));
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
