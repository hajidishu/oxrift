use proxy_config::panel_edit::{Panel, add, remove_binding, set_node_disabled};
use proxy_config::{RemoteConfig, XboardMode, parse_main};

fn parse(yaml: &str) -> proxy_config::Config {
    parse_main(yaml, std::path::Path::new("oxrift.yaml")).expect("valid config")
}

#[test]
fn add_xbnode_node_mode_with_multiple_ids() {
    let source = "schema_version: 2\n";
    let updated = add(
        source,
        Panel::XbnodeNode,
        "https://panel.example.com",
        "12,13",
        "server-token-example",
        "xboard",
    )
    .unwrap()
    .unwrap();
    assert!(updated.contains("interface: xbnode"));
    assert!(updated.contains("mode: node"));
    assert!(updated.contains("node_ids: [12, 13]"));
    assert!(!updated.contains("machine_id"));
    let config = parse(&updated);
    let RemoteConfig::Xbnode(XboardMode::Node(panel)) = &config.remote_configs["xboard"] else {
        panic!("expected xbnode node mode");
    };
    assert_eq!(panel.node_ids, vec![12, 13]);
    assert_eq!(panel.url, "https://panel.example.com");
    assert!(panel.disabled_node_ids.is_empty());
    assert_eq!(panel.websocket, None);
    assert_eq!(panel.metrics, None);
    assert_eq!(panel.device_sync, None);
}

#[test]
fn add_xbnode_node_mode_deduplicates_by_url_and_id() {
    let source = "schema_version: 2\n";
    let first = add(
        source,
        Panel::XbnodeNode,
        "https://panel.example.com",
        "12,13",
        "server-token-example",
        "",
    )
    .unwrap()
    .unwrap();
    let second = add(
        &first,
        Panel::XbnodeNode,
        "https://panel.example.com/",
        "13,14",
        "server-token-example",
        "",
    )
    .unwrap()
    .unwrap();
    assert_eq!(second.matches("interface: xbnode").count(), 2);
    assert!(second.contains("node_ids: [14]"));
    assert!(second.contains("node_ids: [12, 13]"));
    // Same ID with a different key is retained and warns.
    let replaced = add(
        &second,
        Panel::XbnodeNode,
        "https://panel.example.com",
        "14",
        "another-key",
        "",
    );
    assert_eq!(replaced.unwrap(), None);
}

#[test]
fn add_xbnode_machine_mode_is_unchanged() {
    let updated = add(
        "schema_version: 2\n",
        Panel::Xbnode,
        "https://panel.example.com",
        "7",
        "machine-token-example",
        "machine",
    )
    .unwrap()
    .unwrap();
    assert!(updated.contains("machine_id: 7"));
    assert!(updated.contains("mode: machine"));
    assert!(!updated.contains("node_ids"));
    let config = parse(&updated);
    let RemoteConfig::Xbnode(XboardMode::Machine(panel)) = &config.remote_configs["machine"] else {
        panic!("expected xbnode machine mode");
    };
    assert_eq!(panel.machine_id, 7);
}

#[test]
fn xbnode_node_mode_rejects_machine_id_and_unknown_fields() {
    let with_machine = "schema_version: 2\nremote_configs:\n  x:\n    interface: xbnode\n    mode: node\n    url: https://panel.example.com\n    machine_id: 7\n    token: token-value\n    node_ids: [12]\n";
    assert!(parse_main(with_machine, std::path::Path::new("oxrift.yaml")).is_err());
    let unknown = "schema_version: 2\nremote_configs:\n  x:\n    interface: xbnode\n    mode: node\n    url: https://panel.example.com\n    token: token-value\n    node_ids: [12]\n    unsupported: true\n";
    assert!(parse_main(unknown, std::path::Path::new("oxrift.yaml")).is_err());
}

#[test]
fn local_disable_enable_and_unbind_node_mode() {
    let source = add(
        "schema_version: 2\n",
        Panel::XbnodeNode,
        "https://panel.example.com",
        "12,13",
        "server-token-example",
        "xboard",
    )
    .unwrap()
    .unwrap();
    let disabled = set_node_disabled(&source, "xboard", 12, true).unwrap();
    let config = parse(&disabled);
    let RemoteConfig::Xbnode(XboardMode::Node(panel)) = &config.remote_configs["xboard"] else {
        panic!("expected node mode");
    };
    assert_eq!(panel.disabled_node_ids, vec![12]);
    // Idempotent.
    let again = set_node_disabled(&disabled, "xboard", 12, true).unwrap();
    assert_eq!(parse(&again).remote_configs.len(), 1);
    let enabled = set_node_disabled(&disabled, "xboard", 12, false).unwrap();
    let RemoteConfig::Xbnode(XboardMode::Node(panel)) = &parse(&enabled).remote_configs["xboard"]
    else {
        panic!("expected node mode");
    };
    assert!(panel.disabled_node_ids.is_empty());
    assert!(!enabled.contains("disabled_node_ids"));
    assert!(set_node_disabled(&source, "xboard", 99, true).is_err());
    assert!(set_node_disabled(&source, "missing", 12, true).is_err());
    assert!(set_node_disabled(&source, "xboard", 0, true).is_err());

    let unbound = remove_binding(&source, "xboard").unwrap();
    assert!(!unbound.contains("xboard"));
    let config = parse(&unbound);
    assert!(config.remote_configs.is_empty());
    assert!(remove_binding(&unbound, "xboard").is_err());
}

#[test]
fn validation_rejects_invalid_node_lists_and_disabled_ids() {
    let base = |node_ids: &str, disabled: &str, certs: &str| format!(
        "schema_version: 2\nremote_configs:\n  x:\n    interface: xbnode\n    mode: node\n    url: https://panel.example.com\n    token: token-value\n    node_ids: {node_ids}\n    disabled_node_ids: {disabled}\n{certs}"
    );
    assert!(parse_main(&base("[]", "[]", ""), std::path::Path::new("oxrift.yaml")).is_err());
    assert!(parse_main(&base("[12, 12]", "[]", ""), std::path::Path::new("oxrift.yaml")).is_err());
    assert!(parse_main(&base("[12]", "[99]", ""), std::path::Path::new("oxrift.yaml")).is_err());
    assert!(parse_main(&base("[12]", "[0]", ""), std::path::Path::new("oxrift.yaml")).is_err());
    assert!(parse_main(&base("[12]", "[12, 12]", ""), std::path::Path::new("oxrift.yaml")).is_err());
    assert!(parse_main(&base("[12, 13]", "[12]", ""), std::path::Path::new("oxrift.yaml")).is_ok());
    let bad_cert = base("[12]", "[]", "    tls_certificates:\n      \"13\":\n        certificate_file: cert.pem\n        private_key_file: key.pem\n");
    assert!(parse_main(&bad_cert, std::path::Path::new("oxrift.yaml")).is_err());
}

#[test]
fn enhanced_options_are_optional_and_default_enabled() {
    let source = "schema_version: 2\nremote_configs:\n  x:\n    interface: xbnode\n    mode: node\n    url: https://panel.example.com\n    token: token-value\n    node_ids: [12]\n    websocket: false\n    metrics: false\n    device_sync: false\n";
    let config = parse(source);
    let RemoteConfig::Xbnode(XboardMode::Node(panel)) = &config.remote_configs["x"] else {
        panic!("expected node mode");
    };
    assert_eq!(panel.websocket, Some(false));
    assert_eq!(panel.metrics, Some(false));
    assert_eq!(panel.device_sync, Some(false));
}
