use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use futures_util::{SinkExt, StreamExt};
use panel_adapters::{
    NodeMetrics, NodeProtocol, NodeSecurity, NodeStatus, Panel, TlsIdentity, TrafficError, Update,
    Usage, Xboard, XboardEvent, XboardNodeOptions,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Message,
        handshake::derive_accept_key,
        protocol::{Role, WebSocketConfig},
    },
};

#[derive(Clone, Debug)]
struct RequestRecord {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Value,
}

#[derive(Clone, Debug)]
enum WsStep {
    Send(Value),
    ExpectPong,
    Close,
}

struct MockState {
    handshake: Value,
    configs: HashMap<u64, Value>,
    users_override: Option<Value>,
    alive: HashMap<u64, usize>,
    config_etag: String,
    users_etag: String,
    config_status: u16,
    alivelist_status: u16,
    alivelist_delays: HashMap<u64, Duration>,
    fail_next_reports: usize,
    ws_auth_node_id: Option<u64>,
    ws_auth_success_data: Option<Value>,
    ws_steps: Vec<WsStep>,
    requests: Vec<RequestRecord>,
    ws_client_messages: Vec<Value>,
}

impl Default for MockState {
    fn default() -> Self {
        Self {
            handshake: json!({"websocket": {"enabled": false}}),
            configs: HashMap::new(),
            users_override: None,
            alive: HashMap::new(),
            config_etag: "etag-config-1".into(),
            users_etag: "etag-users-1".into(),
            config_status: 200,
            alivelist_status: 200,
            alivelist_delays: HashMap::new(),
            fail_next_reports: 0,
            ws_auth_node_id: None,
            ws_auth_success_data: None,
            ws_steps: Vec::new(),
            requests: Vec::new(),
            ws_client_messages: Vec::new(),
        }
    }
}

fn vless_fixture() -> Value {
    json!({
        "protocol": "vless",
        "listen_ip": "127.0.0.1",
        "server_port": 18443,
        "network": "tcp",
        "networkSettings": {},
        "tls": 1,
        "flow": "",
        "tls_settings": {"server_name": "example.com", "allow_insecure": false, "ech": {"enabled": false}},
        "cert_config": {"cert_mode": "content", "cert_content": "CERT-PEM", "key_content": "KEY-PEM"},
        "base_config": {"pull_interval": 60, "push_interval": 60}
    })
}

fn users_fixture() -> Value {
    json!({"users": [
        {"id": 7, "uuid": "11111111-2222-4333-8444-555555555555", "speed_limit": 12, "device_limit": 3},
        {"id": 8, "uuid": "11111111-2222-4333-8444-666666666666", "speed_limit": 0, "device_limit": 0}
    ]})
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
                let _ = handle_connection(stream, state).await;
            });
        }
    });
    format!("http://{addr}")
}

async fn handle_connection(mut stream: TcpStream, state: Arc<Mutex<MockState>>) -> anyhow::Result<()> {
    let request = match read_request(&mut stream).await? {
        Some(request) => request,
        None => return Ok(()),
    };
    let upgrade = request
        .headers
        .get("upgrade")
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"));
    if request.method == "GET" && request.path == "/ws" && upgrade {
        return handle_websocket(stream, state, request).await;
    }
    if request.method == "GET" && request.path == "/api/v1/server/UniProxy/alivelist" {
        let node_id = request
            .query
            .get("node_id")
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        let delay = state
            .lock()
            .unwrap()
            .alivelist_delays
            .get(&node_id)
            .copied();
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
    }
    let (status, body, headers) = respond(&state, &request);
    let payload = if status == 304 {
        String::new()
    } else {
        body.to_string()
    };
    let reason = match status {
        200 => "OK",
        304 => "Not Modified",
        401 => "Unauthorized",
        _ => "Error",
    };
    let mut response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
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

fn respond(state: &Arc<Mutex<MockState>>, request: &RequestRecord) -> (u16, Value, Vec<(String, String)>) {
    let mut state = state.lock().unwrap();
    state.requests.push(request.clone());
    match (request.method.as_str(), request.path.as_str()) {
        ("POST", "/api/v2/server/handshake") => (200, state.handshake.clone(), vec![]),
        ("GET", "/api/v2/server/config") => {
            if state.config_status != 200 {
                return (state.config_status, json!({"message": "error"}), vec![]);
            }
            if request
                .headers
                .get("if-none-match")
                .is_some_and(|etag| etag.contains(&state.config_etag))
            {
                return (304, Value::Null, vec![("ETag".into(), format!("\"{}\"", state.config_etag))]);
            }
            let node_id = request
                .query
                .get("node_id")
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            let config = state
                .configs
                .get(&node_id)
                .cloned()
                .unwrap_or_else(|| json!({"message": "node not found"}));
            (
                200,
                config,
                vec![("ETag".into(), format!("\"{}\"", state.config_etag))],
            )
        }
        ("GET", "/api/v2/server/user") => {
            if request
                .headers
                .get("if-none-match")
                .is_some_and(|etag| etag.contains(&state.users_etag))
            {
                return (304, Value::Null, vec![("ETag".into(), format!("\"{}\"", state.users_etag))]);
            }
            (
                200,
                state.users_override.clone().unwrap_or_else(users_fixture),
                vec![("ETag".into(), format!("\"{}\"", state.users_etag))],
            )
        }
        ("POST", "/api/v2/server/report") => {
            if state.fail_next_reports > 0 {
                state.fail_next_reports -= 1;
                (500, json!({"message": "report failed"}), vec![])
            } else {
                (200, json!({"data": true}), vec![])
            }
        }
        ("GET", "/api/v1/server/UniProxy/alivelist") => {
            if state.alivelist_status != 200 {
                return (state.alivelist_status, json!({"message": "alivelist error"}), vec![]);
            }
            let alive: serde_json::Map<String, Value> = state
                .alive
                .iter()
                .map(|(uid, count)| (uid.to_string(), json!(count)))
                .collect();
            (200, json!({"alive": alive}), vec![])
        }
        ("POST", "/api/v2/server/machine/nodes") => (
            200,
            json!({"nodes": [{"id": 12}], "base_config": {"pull_interval": 60, "push_interval": 60}}),
            vec![],
        ),
        _ => (404, json!({"message": "not found"}), vec![]),
    }
}

async fn handle_websocket(
    mut stream: TcpStream,
    state: Arc<Mutex<MockState>>,
    request: RequestRecord,
) -> anyhow::Result<()> {
    let node_id = request
        .query
        .get("node_id")
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    let auth_data;
    let steps;
    {
        let mut state = state.lock().unwrap();
        state.requests.push(request.clone());
        let auth_node_id = state.ws_auth_node_id.unwrap_or(node_id);
        auth_data = state
            .ws_auth_success_data
            .clone()
            .unwrap_or_else(|| json!({"node_id": auth_node_id}));
        steps = state.ws_steps.clone();
    }
    let key = request
        .headers
        .get("sec-websocket-key")
        .cloned()
        .unwrap_or_default();
    let accept = derive_accept_key(key.as_bytes());
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    let config = WebSocketConfig::default().max_message_size(Some(16 * 1024 * 1024));
    let mut ws = WebSocketStream::from_raw_socket(stream, Role::Server, Some(config)).await;
    ws.send(Message::Text(
        json!({"event": "auth.success", "data": auth_data})
            .to_string()
            .into(),
    ))
    .await?;
    for step in steps {
        match step {
            WsStep::Send(value) => ws.send(Message::Text(value.to_string().into())).await?,
            WsStep::ExpectPong => {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
                loop {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    match timeout(remaining, ws.next()).await {
                        Ok(Some(Ok(Message::Text(text)))) => {
                            if let Ok(value) = serde_json::from_str::<Value>(&text) {
                                let mut state = state.lock().unwrap();
                                state.ws_client_messages.push(value.clone());
                                if value.get("event").and_then(Value::as_str) == Some("pong") {
                                    break;
                                }
                            }
                        }
                        _ => break,
                    }
                }
            }
            WsStep::Close => {
                let _ = ws.send(Message::Close(None)).await;
                return Ok(());
            }
        }
    }
    let _ = ws.close(None).await;
    Ok(())
}

async fn read_request(stream: &mut TcpStream) -> anyhow::Result<Option<RequestRecord>> {
    let mut buffer = Vec::new();
    let mut temp = [0u8; 4096];
    let head_end;
    loop {
        let read = stream.read(&mut temp).await?;
        if read == 0 {
            return Ok(None);
        }
        buffer.extend_from_slice(&temp[..read]);
        if let Some(index) = find_headers_end(&buffer) {
            head_end = index;
            break;
        }
    }
    let head = String::from_utf8_lossy(&buffer[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or_default();
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default();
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
    let body_start = head_end + 4;
    let mut body = buffer[body_start..].to_vec();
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
    Ok(Some(RequestRecord {
        method,
        path: path.to_string(),
        query,
        headers,
        body,
    }))
}

fn find_headers_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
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
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok();
                if let Some(value) = hex.and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
                    output.push(value);
                    index += 3;
                } else {
                    output.push(bytes[index]);
                    index += 1;
                }
            }
            byte => {
                output.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&output).to_string()
}

fn mock_with_node() -> (Arc<Mutex<MockState>>, String) {
    let state = Arc::new(Mutex::new(MockState::default()));
    {
        let mut locked = state.lock().unwrap();
        locked.configs.insert(12, vless_fixture());
        locked.alive.insert(7, 2);
        locked.alive.insert(8, 1);
    }
    (state, String::new())
}

async fn start_with_node() -> (Arc<Mutex<MockState>>, String) {
    let (state, _) = mock_with_node();
    let url = start_mock(state.clone()).await;
    (state, url)
}

fn node_options() -> XboardNodeOptions {
    XboardNodeOptions::default()
}

fn requests(state: &Arc<Mutex<MockState>>) -> Vec<RequestRecord> {
    state.lock().unwrap().requests.clone()
}

fn report_bodies(state: &Arc<Mutex<MockState>>) -> Vec<Value> {
    requests(state)
        .into_iter()
        .filter(|request| request.method == "POST" && request.path == "/api/v2/server/report")
        .map(|request| request.body)
        .collect()
}

#[tokio::test]
async fn node_mode_uses_global_token_and_node_id_for_every_endpoint() {
    let (state, base) = start_with_node().await;
    let xboard = Xboard::node(
        &base,
        "secret-token-value".into(),
        BTreeMap::new(),
        None,
        node_options(),
    )
    .unwrap();

    let node = match Panel::node(&xboard, 12, None).await.unwrap() {
        Update::Changed { value, etag } => {
            assert_eq!(etag.as_deref(), Some("\"etag-config-1\""));
            value
        }
        Update::Unchanged => panic!("expected changed node"),
    };
    assert!(matches!(node.protocol, NodeProtocol::Vless { .. }));
    assert!(matches!(node.security, NodeSecurity::Tls(TlsIdentity::Pem(_))));
    assert_eq!(node.pull_interval, Duration::from_secs(60));
    assert_eq!(node.push_interval, Duration::from_secs(60));

    // ETag / 304 handling.
    let unchanged = Panel::node(&xboard, 12, Some("\"etag-config-1\""))
        .await
        .unwrap();
    assert!(matches!(unchanged, Update::Unchanged));

    let users = match Panel::users(&xboard, 12, None).await.unwrap() {
        Update::Changed { value, etag } => {
            assert_eq!(etag.as_deref(), Some("\"etag-users-1\""));
            value
        }
        Update::Unchanged => panic!("expected users"),
    };
    assert_eq!(users.specs.len(), 2);
    assert_eq!(users.specs[0].uid, 7);
    assert_eq!(users.specs[0].speed_limit, 12);
    assert_eq!(users.specs[0].device_limit, 3);
    assert!(matches!(
        Panel::users(&xboard, 12, Some("\"etag-users-1\"")).await.unwrap(),
        Update::Unchanged
    ));

    let traffic = BTreeMap::from([(7, [1000u64, 2000u64])]);
    if let Err(error) = Panel::traffic(&xboard, 12, &traffic).await {
        match error {
            TrafficError::NotApplied(error) | TrafficError::Unconfirmed(error) => {
                panic!("traffic report failed: {error:#}")
            }
        }
    }

    let alive = BTreeMap::from([(
        7,
        vec!["203.0.113.9".parse::<IpAddr>().unwrap()],
    )]);
    Panel::online(&xboard, 12, &alive).await.unwrap();

    let counts = Panel::device_counts(&xboard, 12, Duration::from_secs(60))
        .expect("device sync enabled")
        .await
        .unwrap();
    // DeviceCounts has no public getter; verify via the request that was made.
    let alive_list = requests(&state)
        .into_iter()
        .find(|request| request.path == "/api/v1/server/UniProxy/alivelist")
        .expect("alivelist request");
    assert_eq!(alive_list.query.get("token").map(String::as_str), Some("secret-token-value"));
    assert_eq!(alive_list.query.get("node_id").map(String::as_str), Some("12"));
    assert!(!alive_list.query.contains_key("machine_id"));
    drop(counts);

    let status = NodeStatus {
        cpu: 12.5,
        mem: Usage { total: 1000, used: 400 },
        swap: Usage { total: 100, used: 10 },
        disk: Usage { total: 10000, used: 5000 },
    };
    let metrics = NodeMetrics {
        uptime: 42,
        active_users: 2,
        total_users: 2,
        active_connections: 3,
        total_connections: 5,
        kernel_status: true,
    };
    Panel::node_status(&xboard, 12, Some(&status), &metrics)
        .await
        .unwrap();

    let records = requests(&state);
    for request in records.iter().filter(|r| r.path.starts_with("/api/")) {
        let has_token = request.query.get("token").map(String::as_str) == Some("secret-token-value")
            || request.body.get("token").and_then(Value::as_str) == Some("secret-token-value");
        assert!(
            has_token,
            "missing token on {} {}",
            request.method,
            request.path
        );
        assert!(
            !request.query.contains_key("machine_id")
                && request.body.get("machine_id").is_none(),
            "node mode must not send machine_id on {} {}",
            request.method,
            request.path
        );
        assert_eq!(
            request.body.get("node_id").and_then(Value::as_u64).or_else(|| {
                request.query.get("node_id").and_then(|value| value.parse().ok())
            }),
            Some(12),
            "missing node_id on {} {}",
            request.method,
            request.path
        );
    }
    for request in records.iter().filter(|r| r.path.ends_with("/report")) {
        assert!(request.body.get("node_id").is_some());
        assert!(!request.body.get("machine_id").is_some());
    }

    let bodies = report_bodies(&state);
    assert!(bodies.iter().any(|body| body.get("traffic") == Some(&json!({"7": [1000, 2000]}))));
    assert!(bodies.iter().any(|body| body.get("alive") == Some(&json!({"7": ["203.0.113.9"]}))));
    assert!(bodies.iter().any(|body| body.get("online") == Some(&json!({"7": 1}))));
    assert!(bodies.iter().any(|body| {
        body.get("status")
            .and_then(|status| status.get("cpu"))
            .and_then(Value::as_f64)
            == Some(12.5)
            && body.pointer("/status/mem/total").and_then(Value::as_u64) == Some(1000)
            && body.pointer("/status/disk/used").and_then(Value::as_u64) == Some(5000)
            && body.pointer("/metrics/uptime").and_then(Value::as_u64) == Some(42)
            && body.pointer("/metrics/active_users").and_then(Value::as_u64) == Some(2)
            && body.pointer("/metrics/active_connections").and_then(Value::as_u64) == Some(3)
            && body.pointer("/metrics/total_connections").and_then(Value::as_u64) == Some(5)
            && body.pointer("/metrics/kernel_status").and_then(Value::as_bool) == Some(true)
    }));
}

#[tokio::test]
async fn node_mode_reports_errors_without_leaking_the_token() {
    let (state, base) = start_with_node().await;
    state.lock().unwrap().config_status = 401;
    let xboard = Xboard::node(
        &base,
        "top-secret-token-value".into(),
        BTreeMap::new(),
        None,
        node_options(),
    )
    .unwrap();
    let text = match Panel::node(&xboard, 12, None).await {
        Ok(_) => panic!("expected configuration error"),
        Err(error) => format!("{error:#}"),
    };
    assert!(text.contains("401"), "{text}");
    assert!(!text.contains("top-secret-token-value"), "{text}");
}

#[tokio::test]
async fn machine_mode_still_sends_machine_id() {
    let (state, base) = start_with_node().await;
    let xboard = Xboard::new(
        &base,
        7,
        "machine-token-value".into(),
        BTreeMap::new(),
        None,
    )
    .unwrap();
    let result = xboard.discover().await.unwrap();
    match result {
        panel_adapters::MachineNodes::Assigned { ids, .. } => assert_eq!(ids, vec![12]),
        _ => panic!("expected assigned nodes"),
    }
    let request = requests(&state)
        .into_iter()
        .find(|request| request.path == "/api/v2/server/machine/nodes")
        .unwrap();
    assert_eq!(request.body.get("machine_id").and_then(Value::as_u64), Some(7));
    assert_eq!(request.body.get("token").and_then(Value::as_str), Some("machine-token-value"));
    assert_eq!(request.body.get("node_id"), None);
}

#[tokio::test]
async fn node_mode_websocket_handshake_settings_events_and_fallback() {
    let (state, base) = start_with_node().await;
    {
        let mut locked = state.lock().unwrap();
        let ws_url = format!("{}/ws", base.replacen("http://", "ws://", 1));
        locked.handshake = json!({
            "websocket": {"enabled": true, "ws_url": ws_url},
            "settings": {"push_interval": 5, "pull_interval": 7}
        });
        locked.ws_steps = vec![
            WsStep::Send(json!({"event": "ping"})),
            WsStep::ExpectPong,
            WsStep::Send(json!({"event": "sync.config", "data": {"node_id": 12}})),
            WsStep::Send(json!({"event": "sync.users", "data": {"node_id": 12}})),
            WsStep::Send(json!({"event": "sync.user.delta", "data": {"node_id": 12, "action": "add", "users": []}})),
            WsStep::Send(json!({"event": "sync.nodes", "data": {"nodes": []}})),
            WsStep::Close,
        ];
    }
    let xboard = Xboard::node(
        &base,
        "secret-token-value".into(),
        BTreeMap::new(),
        None,
        node_options(),
    )
    .unwrap();
    let mut events = Vec::new();
    let connected = timeout(
        Duration::from_secs(10),
        xboard.watch_node(12, |event| match event {
            XboardEvent::Ready => events.push("ready"),
            XboardEvent::Node(id) => events.push(if id == 12 { "node12" } else { "other" }),
            XboardEvent::Nodes => events.push("nodes"),
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(connected);
    assert!(events.contains(&"ready"));
    assert!(events.iter().filter(|event| **event == "node12").count() >= 4);
    let records = requests(&state);
    let handshake = records
        .iter()
        .find(|request| request.path == "/api/v2/server/handshake")
        .unwrap();
    assert_eq!(handshake.body.get("token").and_then(Value::as_str), Some("secret-token-value"));
    assert_eq!(handshake.body.get("node_id").and_then(Value::as_u64), Some(12));
    assert_eq!(handshake.body.get("machine_id"), None);
    let ws = records
        .iter()
        .find(|request| request.path == "/ws")
        .unwrap();
    assert_eq!(ws.query.get("token").map(String::as_str), Some("secret-token-value"));
    assert_eq!(ws.query.get("node_id").map(String::as_str), Some("12"));
    assert!(!ws.query.contains_key("machine_id"));
    assert_eq!(
        state.lock().unwrap().ws_client_messages,
        vec![json!({"event": "pong"})]
    );

    // Handshake settings override the node configuration intervals.
    let node = match Panel::node(&xboard, 12, None).await.unwrap() {
        Update::Changed { value, .. } => value,
        Update::Unchanged => panic!("expected node"),
    };
    assert_eq!(node.pull_interval, Duration::from_secs(7));
    assert_eq!(node.push_interval, Duration::from_secs(5));
}

#[tokio::test]
async fn node_mode_websocket_disabled_and_wrong_node_auth() {
    let (state, base) = start_with_node().await;
    let xboard = Xboard::node(
        &base,
        "secret-token-value".into(),
        BTreeMap::new(),
        None,
        node_options(),
    )
    .unwrap();
    // WS disabled by panel: safe fallback signalling (polling remains).
    let connected = xboard.watch_node(12, |_| {}).await.unwrap();
    assert!(!connected);
    assert!(requests(&state).iter().all(|request| request.path != "/ws"));

    // A mismatched auth.success must be rejected.
    {
        let mut locked = state.lock().unwrap();
        let ws_url = format!("{}/ws", base.replacen("http://", "ws://", 1));
        locked.handshake = json!({"websocket": {"enabled": true, "ws_url": ws_url}});
        locked.ws_auth_node_id = Some(99);
        locked.ws_steps = vec![WsStep::Close];
    }
    let error = xboard.watch_node(12, |_| {}).await.unwrap_err();
    assert!(format!("{error:#}").contains("authenticate this node"));
}

#[tokio::test]
async fn node_mode_websocket_can_be_disabled_by_configuration() {
    let (state, base) = start_with_node().await;
    let ws_url = format!("{}/ws", base.replacen("http://", "ws://", 1));
    state.lock().unwrap().handshake = json!({"websocket": {"enabled": true, "ws_url": ws_url}});
    let options = XboardNodeOptions {
        websocket: false,
        metrics: true,
        device_sync: true,
    };
    let xboard = Xboard::node(&base, "secret-token-value".into(), BTreeMap::new(), None, options)
        .unwrap();
    // The runtime does not call watch_node when websocket=false; HTTP polling
    // still works and node status/metrics remain enabled.
    assert!(Panel::node(&xboard, 12, None).await.is_ok());
    assert!(xboard.wants_node_status());
    assert!(Panel::device_counts(&xboard, 12, Duration::from_secs(60)).is_some());
}

#[tokio::test]
async fn node_mode_metrics_and_device_sync_can_be_disabled() {
    let (_state, base) = start_with_node().await;
    let options = XboardNodeOptions {
        websocket: true,
        metrics: false,
        device_sync: false,
    };
    let xboard = Xboard::node(&base, "secret-token-value".into(), BTreeMap::new(), None, options)
        .unwrap();
    assert!(!xboard.wants_node_status());
    assert!(Panel::device_counts(&xboard, 12, Duration::from_secs(60)).is_none());
}

#[tokio::test]
async fn node_mode_user_updates_drop_expired_or_banned_users() {
    let (state, base) = start_with_node().await;
    let xboard = Xboard::node(
        &base,
        "secret-token-value".into(),
        BTreeMap::new(),
        None,
        node_options(),
    )
    .unwrap();
    let initial = match Panel::users(&xboard, 12, None).await.unwrap() {
        Update::Changed { value, etag } => (value, etag),
        Update::Unchanged => panic!("expected initial users"),
    };
    assert_eq!(initial.0.specs.len(), 2);
    // Panel excludes expired/banned/over-quota users from the next snapshot
    // and changes the ETag; the node-side replace then revokes them.
    {
        let mut locked = state.lock().unwrap();
        locked.users_etag = "etag-users-2".into();
        locked.users_override = Some(json!({"users": [
            {"id": 8, "uuid": "11111111-2222-4333-8444-666666666666", "speed_limit": 0, "device_limit": 0}
        ]}));
    }
    let updated = match Panel::users(&xboard, 12, initial.1.as_deref()).await.unwrap() {
        Update::Changed { value, etag } => {
            assert_eq!(etag.as_deref(), Some("\"etag-users-2\""));
            value
        }
        Update::Unchanged => panic!("expected changed users"),
    };
    assert_eq!(updated.specs.len(), 1);
    assert_eq!(updated.specs[0].uid, 8);
}

#[tokio::test]
async fn sync_devices_event_invalidates_alivelist_cache() {
    let (state, base) = start_with_node().await;
    let xboard = Xboard::node(
        &base,
        "secret-token-value".into(),
        BTreeMap::new(),
        None,
        node_options(),
    )
    .unwrap();
    let _first = Panel::device_counts(&xboard, 12, Duration::from_secs(60))
        .expect("device sync enabled")
        .await
        .unwrap();
    let _cached = Panel::device_counts(&xboard, 12, Duration::from_secs(60))
        .expect("device sync enabled")
        .await
        .unwrap();
    let count_alivelist = |state: &Arc<Mutex<MockState>>| {
        requests(state)
            .into_iter()
            .filter(|request| request.path == "/api/v1/server/UniProxy/alivelist")
            .count()
    };
    assert_eq!(count_alivelist(&state), 1, "second call within TTL must be cached");
    {
        let mut locked = state.lock().unwrap();
        let ws_url = format!("{}/ws", base.replacen("http://", "ws://", 1));
        locked.handshake = json!({"websocket": {"enabled": true, "ws_url": ws_url}});
        locked.ws_steps = vec![
            WsStep::Send(json!({"event": "sync.devices", "data": {"node_id": 12, "users": {"7": ["203.0.113.9"]}}})),
            WsStep::Close,
        ];
    }
    let connected = timeout(
        Duration::from_secs(10),
        xboard.watch_node(12, |_| {}),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(connected);
    let _refreshed = Panel::device_counts(&xboard, 12, Duration::from_secs(60))
        .expect("device sync enabled")
        .await
        .unwrap();
    assert_eq!(
        count_alivelist(&state),
        2,
        "sync.devices must bypass the alivelist TTL cache"
    );
    let _cached_again = Panel::device_counts(&xboard, 12, Duration::from_secs(60))
        .expect("device sync enabled")
        .await
        .unwrap();
    assert_eq!(
        count_alivelist(&state),
        2,
        "dirty flag must be consumed after the forced refresh"
    );
}

#[tokio::test]
async fn websocket_auth_success_without_node_id_is_rejected() {
    let (state, base) = start_with_node().await;
    {
        let mut locked = state.lock().unwrap();
        let ws_url = format!("{}/ws", base.replacen("http://", "ws://", 1));
        locked.handshake = json!({"websocket": {"enabled": true, "ws_url": ws_url}});
        locked.ws_auth_success_data = Some(json!({}));
        locked.ws_steps = vec![WsStep::Close];
    }
    let xboard = Xboard::node(
        &base,
        "secret-token-value".into(),
        BTreeMap::new(),
        None,
        node_options(),
    )
    .unwrap();
    let error = xboard.watch_node(12, |_| {}).await.unwrap_err();
    assert!(format!("{error:#}").contains("authenticate this node"));
}

#[tokio::test]
async fn machine_mode_skips_strict_node_validation_and_accepts_empty_objects() {
    let (state, base) = start_with_node().await;
    {
        let mut locked = state.lock().unwrap();
        locked.configs.insert(
            12,
            json!({
                "protocol": "vless",
                "listen_ip": "127.0.0.1",
                "server_port": 18443,
                "network": "tcp",
                "networkSettings": {},
                "tls": 0,
                "flow": "",
                "routes": {},
                "custom_outbounds": {},
                "custom_routes": {},
                "custom_route_rules": {},
                "future_upstream_field": {"policy": "unknown"},
                "base_config": {"pull_interval": 60, "push_interval": 60}
            }),
        );
    }
    let machine = Xboard::new(
        &base,
        7,
        "machine-token-value".into(),
        BTreeMap::new(),
        None,
    )
    .unwrap();
    let node = match Panel::node(&machine, 12, None).await.unwrap() {
        Update::Changed { value, .. } => value,
        Update::Unchanged => panic!("expected node config"),
    };
    assert!(matches!(node.protocol, NodeProtocol::Vless { .. }));
    let machine_request = requests(&state)
        .into_iter()
        .find(|request| request.path == "/api/v2/server/config")
        .unwrap();
    assert_eq!(machine_request.query.get("machine_id").map(String::as_str), Some("7"));

    // The same payload in node mode is rejected because strict unknown-field
    // validation applies to node mode.
    let node_panel = Xboard::node(
        &base,
        "secret-token-value".into(),
        BTreeMap::new(),
        None,
        node_options(),
    )
    .unwrap();
    let error = match Panel::node(&node_panel, 12, None).await {
        Ok(_) => panic!("expected strict node-mode validation error"),
        Err(error) => format!("{error:#}"),
    };
    assert!(error.contains("unsupported Xboard node config field"));
}

fn online_bodies(state: &Arc<Mutex<MockState>>, node_id: u64) -> Vec<Value> {
    report_bodies(state)
        .into_iter()
        .filter(|body| body.get("online").is_some() || body.get("alive").is_some())
        .filter(|body| body.get("node_id").and_then(Value::as_u64) == Some(node_id))
        .collect()
}

fn alivelist_count(state: &Arc<Mutex<MockState>>, node_id: u64) -> usize {
    requests(state)
        .into_iter()
        .filter(|request| request.path == "/api/v1/server/UniProxy/alivelist")
        .filter(|request| {
            request
                .query
                .get("node_id")
                .and_then(|value| value.parse::<u64>().ok())
                == Some(node_id)
        })
        .count()
}

#[tokio::test]
async fn node_mode_online_clears_offline_users_and_retries_failed_clear() {
    let (state, base) = start_with_node().await;
    let xboard = Xboard::node(
        &base,
        "secret-token-value".into(),
        BTreeMap::new(),
        None,
        node_options(),
    )
    .unwrap();
    let ip7: IpAddr = "203.0.113.7".parse().unwrap();
    let ip8: IpAddr = "203.0.113.8".parse().unwrap();
    let both = BTreeMap::from([(7u64, vec![ip7]), (8, vec![ip8])]);
    Panel::online(&xboard, 12, &both).await.unwrap();
    let only7 = BTreeMap::from([(7u64, vec![ip7])]);
    Panel::online(&xboard, 12, &only7).await.unwrap();
    let empty = BTreeMap::new();
    Panel::online(&xboard, 12, &empty).await.unwrap();
    let bodies = online_bodies(&state, 12);
    assert_eq!(bodies.len(), 3);
    assert_eq!(bodies[0].get("online"), Some(&json!({"7": 1, "8": 1})));
    assert_eq!(bodies[1].get("online"), Some(&json!({"7": 1, "8": 0})));
    assert_eq!(bodies[1].get("alive"), Some(&json!({"7": ["203.0.113.7"], "8": []})));
    assert_eq!(bodies[2].get("online"), Some(&json!({"7": 0})));
    assert_eq!(bodies[2].get("alive"), Some(&json!({"7": []})));

    // Failed offline clear keeps the uid pending for the next attempt.
    Panel::online(&xboard, 12, &only7).await.unwrap();
    state.lock().unwrap().fail_next_reports = 1;
    let first_clear = Panel::online(&xboard, 12, &empty).await;
    assert!(first_clear.is_err());
    Panel::online(&xboard, 12, &empty).await.unwrap();
    let bodies = online_bodies(&state, 12);
    let last_two: Vec<_> = bodies.iter().rev().take(2).collect();
    assert_eq!(last_two[0].get("online"), Some(&json!({"7": 0})));
    assert_eq!(last_two[1].get("online"), Some(&json!({"7": 0})));
    // After the successful clear no extra clear is emitted.
    let before = online_bodies(&state, 12).len();
    Panel::online(&xboard, 12, &empty).await.unwrap();
    assert_eq!(online_bodies(&state, 12).len(), before + 1);
    assert_eq!(
        online_bodies(&state, 12).last().unwrap().get("alive"),
        Some(&json!({}))
    );
}

#[tokio::test]
async fn offline_clear_success_invalidates_alivelist_cache() {
    let (state, base) = start_with_node().await;
    let xboard = Xboard::node(
        &base,
        "secret-token-value".into(),
        BTreeMap::new(),
        None,
        node_options(),
    )
    .unwrap();
    let _ = Panel::device_counts(&xboard, 12, Duration::from_secs(60))
        .unwrap()
        .await
        .unwrap();
    let _ = Panel::device_counts(&xboard, 12, Duration::from_secs(60))
        .unwrap()
        .await
        .unwrap();
    assert_eq!(alivelist_count(&state, 12), 1);
    let online = BTreeMap::from([(7u64, vec!["203.0.113.7".parse::<IpAddr>().unwrap()])]);
    Panel::online(&xboard, 12, &online).await.unwrap();
    assert_eq!(alivelist_count(&state, 12), 1);
    Panel::online(&xboard, 12, &BTreeMap::new()).await.unwrap();
    let _ = Panel::device_counts(&xboard, 12, Duration::from_secs(60))
        .unwrap()
        .await
        .unwrap();
    assert_eq!(alivelist_count(&state, 12), 2);
}

#[tokio::test]
async fn node_status_can_omit_status_while_always_sending_metrics() {
    let (state, base) = start_with_node().await;
    let xboard = Xboard::node(
        &base,
        "secret-token-value".into(),
        BTreeMap::new(),
        None,
        node_options(),
    )
    .unwrap();
    let metrics = NodeMetrics {
        uptime: 7,
        active_users: 1,
        total_users: 2,
        active_connections: 3,
        total_connections: 4,
        kernel_status: false,
    };
    Panel::node_status(&xboard, 12, None, &metrics).await.unwrap();
    let body = report_bodies(&state).into_iter().last().unwrap();
    assert!(body.get("status").is_none());
    assert_eq!(body.pointer("/metrics/kernel_status").and_then(Value::as_bool), Some(false));
    assert_eq!(body.pointer("/metrics/active_connections").and_then(Value::as_u64), Some(3));
    assert_eq!(body.pointer("/metrics/total_connections").and_then(Value::as_u64), Some(4));
}

#[tokio::test]
async fn handshake_settings_are_lenient_per_node_and_clearable() {
    let (state, base) = start_with_node().await;
    let ws_url = format!("{}/ws", base.replacen("http://", "ws://", 1));
    {
        let mut locked = state.lock().unwrap();
        locked.configs.insert(13, vless_fixture());
        locked.ws_steps = vec![WsStep::Close];
    }
    let xboard = Xboard::node(
        &base,
        "secret-token-value".into(),
        BTreeMap::new(),
        None,
        node_options(),
    )
    .unwrap();
    // Per-node isolation.
    state.lock().unwrap().handshake = json!({
        "websocket": {"enabled": true, "ws_url": ws_url},
        "settings": {"pull_interval": 7, "push_interval": 5}
    });
    assert!(xboard.watch_node(12, |_| {}).await.unwrap());
    state.lock().unwrap().handshake = json!({
        "websocket": {"enabled": true, "ws_url": ws_url},
        "settings": {"pull_interval": 11, "push_interval": 9}
    });
    assert!(xboard.watch_node(13, |_| {}).await.unwrap());
    let node12 = match Panel::node(&xboard, 12, None).await.unwrap() {
        Update::Changed { value, .. } => value,
        Update::Unchanged => panic!("expected node 12"),
    };
    let node13 = match Panel::node(&xboard, 13, None).await.unwrap() {
        Update::Changed { value, .. } => value,
        Update::Unchanged => panic!("expected node 13"),
    };
    assert_eq!(node12.pull_interval, Duration::from_secs(7));
    assert_eq!(node12.push_interval, Duration::from_secs(5));
    assert_eq!(node13.pull_interval, Duration::from_secs(11));
    assert_eq!(node13.push_interval, Duration::from_secs(9));

    // Omitting settings clears the previous override for that node only, and
    // forces a fresh config read instead of being swallowed by a 304.
    state.lock().unwrap().handshake = json!({"websocket": {"enabled": true, "ws_url": ws_url}});
    assert!(xboard.watch_node(12, |_| {}).await.unwrap());
    let node12 = match Panel::node(&xboard, 12, Some("\"etag-config-1\"")).await.unwrap() {
        Update::Changed { value, .. } => value,
        Update::Unchanged => panic!("cleared settings must bypass ETag"),
    };
    assert_eq!(node12.pull_interval, Duration::from_secs(60));
    assert_eq!(node12.push_interval, Duration::from_secs(60));
    let node13 = match Panel::node(&xboard, 13, None).await.unwrap() {
        Update::Changed { value, .. } => value,
        Update::Unchanged => panic!("expected node 13"),
    };
    assert_eq!(node13.pull_interval, Duration::from_secs(11));
    assert_eq!(node13.push_interval, Duration::from_secs(9));

    // Explicit zero clears fields too.
    state.lock().unwrap().handshake = json!({
        "websocket": {"enabled": true, "ws_url": ws_url},
        "settings": {"pull_interval": 3, "push_interval": 4}
    });
    assert!(xboard.watch_node(13, |_| {}).await.unwrap());
    let node13 = match Panel::node(&xboard, 13, None).await.unwrap() {
        Update::Changed { value, .. } => value,
        Update::Unchanged => panic!("expected node 13"),
    };
    assert_eq!(node13.pull_interval, Duration::from_secs(3));
    assert_eq!(node13.push_interval, Duration::from_secs(4));
    state.lock().unwrap().handshake = json!({
        "websocket": {"enabled": true, "ws_url": ws_url},
        "settings": {"pull_interval": 0, "push_interval": 0}
    });
    assert!(xboard.watch_node(13, |_| {}).await.unwrap());
    let node13 = match Panel::node(&xboard, 13, None).await.unwrap() {
        Update::Changed { value, .. } => value,
        Update::Unchanged => panic!("expected node 13"),
    };
    assert_eq!(node13.pull_interval, Duration::from_secs(60));
    assert_eq!(node13.push_interval, Duration::from_secs(60));
}

#[tokio::test]
async fn abnormal_handshake_settings_warn_but_never_abort_ws() {
    let (state, base) = start_with_node().await;
    let ws_url = format!("{}/ws", base.replacen("http://", "ws://", 1));
    let bad = vec![
        json!("broken"),
        json!({"pull_interval": -5, "push_interval": 10}),
        json!({"pull_interval": u64::MAX, "push_interval": 10}),
        json!([1, 2]),
    ];
    let xboard = Xboard::node(
        &base,
        "secret-token-value".into(),
        BTreeMap::new(),
        None,
        node_options(),
    )
    .unwrap();
    for settings in &bad {
        state.lock().unwrap().handshake = json!({
            "websocket": {"enabled": true, "ws_url": ws_url},
            "settings": settings
        });
        state.lock().unwrap().ws_steps = vec![WsStep::Close];
        assert!(xboard.watch_node(12, |_| {}).await.unwrap());
    }
    let node = match Panel::node(&xboard, 12, None).await.unwrap() {
        Update::Changed { value, .. } => value,
        Update::Unchanged => panic!("expected node"),
    };
    assert_eq!(node.pull_interval, Duration::from_secs(60));
    assert_eq!(node.push_interval, Duration::from_secs(10));

    // Machine watch ignores abnormal settings completely (upstream behavior).
    let machine = Xboard::new(
        &base,
        7,
        "machine-token-value".into(),
        BTreeMap::new(),
        None,
    )
    .unwrap();
    for settings in &bad {
        {
            let mut locked = state.lock().unwrap();
            locked.handshake = json!({
                "websocket": {"enabled": true, "ws_url": ws_url},
                "settings": settings
            });
            locked.ws_auth_success_data = Some(json!({"machine_id": 7}));
            locked.ws_steps = vec![WsStep::Close];
        }
        assert!(machine.watch(|_| {}).await.unwrap());
    }
    // Even valid machine-mode handshake settings are ignored.
    state.lock().unwrap().handshake = json!({
        "websocket": {"enabled": true, "ws_url": ws_url},
        "settings": {"pull_interval": 7, "push_interval": 5}
    });
    assert!(machine.watch(|_| {}).await.unwrap());
    let node = match Panel::node(&machine, 12, None).await.unwrap() {
        Update::Changed { value, .. } => value,
        Update::Unchanged => panic!("expected machine node"),
    };
    assert_eq!(node.pull_interval, Duration::from_secs(60));
    assert_eq!(node.push_interval, Duration::from_secs(60));
}

#[tokio::test]
async fn alivelist_requests_are_locked_per_node_not_globally() {
    let (state, base) = start_with_node().await;
    state
        .lock()
        .unwrap()
        .alivelist_delays
        .insert(12, Duration::from_millis(900));
    let xboard = Arc::new(
        Xboard::node(
            &base,
            "secret-token-value".into(),
            BTreeMap::new(),
            None,
            node_options(),
        )
        .unwrap(),
    );
    let p12 = xboard.clone();
    let task12 = tokio::spawn(async move {
        p12.device_counts(12, Duration::from_secs(60))
            .unwrap()
            .await
            .map(|_| ())
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    let started = tokio::time::Instant::now();
    let _ = xboard
        .device_counts(13, Duration::from_secs(60))
        .unwrap()
        .await
        .unwrap();
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "node 13 alivelist was blocked by node 12: {elapsed:?}"
    );
    assert!(!task12.is_finished(), "node 12 delayed request should still be in flight");
    assert!(task12.await.unwrap().is_ok());
    assert_eq!(alivelist_count(&state, 12), 1);
    assert_eq!(alivelist_count(&state, 13), 1);
}

#[tokio::test]
async fn node_mode_does_not_report_short_connections() {
    let (_state, base) = start_with_node().await;
    let xboard = Xboard::node(
        &base,
        "secret-token-value".into(),
        BTreeMap::new(),
        None,
        node_options(),
    )
    .unwrap();
    assert!(!xboard.report_short_connections());
}

#[tokio::test]
async fn node_mode_decodes_null_or_missing_device_limit_as_unlimited() {
    let (state, base) = start_with_node().await;
    state.lock().unwrap().users_override = Some(json!({"users": [
        {"id": 7, "uuid": "11111111-2222-4333-8444-555555555555", "speed_limit": 0, "device_limit": null},
        {"id": 8, "uuid": "11111111-2222-4333-8444-666666666666", "speed_limit": 0}
    ]}));
    let xboard = Xboard::node(
        &base,
        "secret-token-value".into(),
        BTreeMap::new(),
        None,
        node_options(),
    )
    .unwrap();
    let users = match Panel::users(&xboard, 12, None).await.unwrap() {
        Update::Changed { value, .. } => value,
        Update::Unchanged => panic!("expected users"),
    };
    assert_eq!(users.specs.len(), 2);
    assert!(users.specs.iter().all(|spec| spec.device_limit == 0));
}

#[tokio::test]
async fn handshake_change_flag_survives_failed_config_get() {
    let (state, base) = start_with_node().await;
    let ws_url = format!("{}/ws", base.replacen("http://", "ws://", 1));
    let xboard = Xboard::node(
        &base,
        "secret-token-value".into(),
        BTreeMap::new(),
        None,
        node_options(),
    )
    .unwrap();
    let etag = match Panel::node(&xboard, 12, None).await.unwrap() {
        Update::Changed { etag, .. } => etag.expect("initial etag"),
        Update::Unchanged => panic!("expected initial node config"),
    };
    // Handshake updates intervals for node 12.
    {
        let mut locked = state.lock().unwrap();
        locked.handshake = json!({
            "websocket": {"enabled": true, "ws_url": ws_url},
            "settings": {"pull_interval": 9, "push_interval": 4}
        });
        locked.ws_steps = vec![WsStep::Close];
    }
    assert!(xboard.watch_node(12, |_| {}).await.unwrap());

    // First config GET fails with 500; change flag must NOT be lost.
    state.lock().unwrap().config_status = 500;
    assert!(Panel::node(&xboard, 12, Some(&etag)).await.is_err());

    // Second config GET succeeds and MUST still skip ETag to apply new intervals.
    state.lock().unwrap().config_status = 200;
    let node = match Panel::node(&xboard, 12, Some(&etag)).await.unwrap() {
        Update::Changed { value, .. } => value,
        Update::Unchanged => panic!("failed GET must preserve handshake change flag and skip ETag"),
    };
    assert_eq!(node.pull_interval, Duration::from_secs(9));
    assert_eq!(node.push_interval, Duration::from_secs(4));

    // After success, the flag is cleared so a subsequent call with the same ETag returns 304.
    assert!(matches!(
        Panel::node(&xboard, 12, Some(&etag)).await.unwrap(),
        Update::Unchanged
    ));
}

#[tokio::test]
async fn machine_mode_accepts_lenient_multiplex_fields_while_node_mode_rejects() {
    let (state, base) = start_with_node().await;
    let machine = Xboard::new(
        &base,
        7,
        "machine-token-value".into(),
        BTreeMap::new(),
        None,
    )
    .unwrap();
    let node_panel = Xboard::node(
        &base,
        "secret-token-value".into(),
        BTreeMap::new(),
        None,
        node_options(),
    )
    .unwrap();

    for (label, multiplex) in [
        (
            "unknown multiplex field",
            json!({"enabled": true, "protocol": "yamux", "unknown_nested": 123}),
        ),
        (
            "unknown brutal field",
            json!({"enabled": true, "protocol": "yamux", "brutal": {"enabled": false, "extra_brutal": true}}),
        ),
        (
            "min_streams",
            json!({"enabled": true, "protocol": "yamux", "min_streams": 2}),
        ),
    ] {
        let mut cfg = vless_fixture();
        cfg["multiplex"] = multiplex;
        state.lock().unwrap().configs.insert(12, cfg);

        let machine_node = match Panel::node(&machine, 12, None).await {
            Ok(Update::Changed { value, .. }) => value,
            Ok(Update::Unchanged) => panic!("machine mode unexpectedly returned Unchanged for {label}"),
            Err(error) => panic!("machine mode must accept {label}, got {error:#}"),
        };
        assert!(machine_node.multiplex.is_some());

        let err = match Panel::node(&node_panel, 12, None).await {
            Ok(_) => panic!("node mode must reject {label}"),
            Err(error) => format!("{error:#}"),
        };
        if label == "min_streams" {
            assert!(
                err.contains("Xboard multiplex.min_streams is not supported"),
                "unexpected error for {label}: {err}"
            );
        }
    }
}

#[tokio::test]
async fn alivelist_dirty_flag_survives_failed_refresh_and_bypasses_ttl_on_retry() {
    let (state, base) = start_with_node().await;
    let xboard = Xboard::node(
        &base,
        "secret-token-value".into(),
        BTreeMap::new(),
        None,
        node_options(),
    )
    .unwrap();
    // Initial fetch populates cache with {7: 2}.
    let first = Panel::device_counts(&xboard, 12, Duration::from_secs(60))
        .unwrap()
        .await
        .unwrap();
    assert_eq!(first.count(7), Some(2));
    assert_eq!(alivelist_count(&state, 12), 1);

    // Invalidate cache, then fail the first refresh with 500.
    xboard.invalidate_devices(12);
    state.lock().unwrap().alivelist_status = 500;
    assert!(
        Panel::device_counts(&xboard, 12, Duration::from_secs(60))
            .unwrap()
            .await
            .is_err()
    );
    assert_eq!(alivelist_count(&state, 12), 2);

    // Update panel state to {7: 0} and restore 200. Second call within TTL MUST
    // still bypass cache and fetch the new value instead of returning stale {7: 2}.
    {
        let mut locked = state.lock().unwrap();
        locked.alivelist_status = 200;
        locked.alive.insert(7, 0);
    }
    let refreshed = Panel::device_counts(&xboard, 12, Duration::from_secs(60))
        .unwrap()
        .await
        .expect("retry after failed invalidated refresh must succeed");
    assert_eq!(refreshed.count(7), Some(0));
    assert_eq!(alivelist_count(&state, 12), 3);

    // Subsequent call within TTL uses the newly cached {7: 0}.
    let cached = Panel::device_counts(&xboard, 12, Duration::from_secs(60))
        .unwrap()
        .await
        .unwrap();
    assert_eq!(cached.count(7), Some(0));
    assert_eq!(alivelist_count(&state, 12), 3);
}
