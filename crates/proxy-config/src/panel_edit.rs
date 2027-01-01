use std::collections::HashSet;

use anyhow::{Context, Result, bail, ensure};
use yaml_serde::Value;

use crate::{Config, RemoteConfig, SecretValue, XboardMode};

#[derive(Clone, Copy)]
pub enum Panel {
    V2node,
    Xbnode,
    XbnodeNode,
    Ppanel,
}

pub fn add(
    source: &str,
    kind: Panel,
    url: &str,
    ids: &str,
    key: &str,
    name: &str,
) -> Result<Option<String>> {
    ensure!(
        !url.is_empty() && !key.is_empty() && !url.chars().chain(key.chars()).any(char::is_control),
        "invalid panel URL or key"
    );
    let config: Config = yaml_serde::from_str(source.trim_start_matches('\u{feff}'))?;
    ensure!(
        config.schema_version == 2,
        "unsupported configuration version"
    );
    let mut seen = HashSet::new();
    let mut numbers = Vec::new();
    for part in ids.split(',') {
        let id = part.parse::<u64>().context("invalid panel ID")?;
        ensure!(id > 0 && part == id.to_string(), "expected positive ID");
        if seen.insert(id) {
            numbers.push(id);
        }
    }
    ensure!(
        !matches!(kind, Panel::Xbnode) || !ids.contains(','),
        "expected one machine ID"
    );
    for binding in config.remote_configs.values() {
        let (host, secret, assigned): (_, _, &[u64]) = match (kind, binding) {
            (Panel::V2node, RemoteConfig::V2node(p)) => (&p.url, &p.token, &p.node_ids),
            (Panel::Ppanel, RemoteConfig::Ppanel(p)) => (&p.url, &p.secret_key, &p.server_ids),
            (Panel::Xbnode, RemoteConfig::Xbnode(XboardMode::Machine(p))) => {
                (&p.url, &p.token, std::slice::from_ref(&p.machine_id))
            }
            (Panel::XbnodeNode, RemoteConfig::Xbnode(XboardMode::Node(p))) => {
                (&p.url, &p.token, &p.node_ids)
            }
            _ => continue,
        };
        if host.trim_end_matches('/') == url.trim_end_matches('/') {
            let overlap = assigned.iter().any(|id| seen.contains(id));
            if overlap && !matches!(secret, SecretValue::Literal(value) if value == key) {
                eprintln!("已有 ID 的密钥不同，保留原密钥。如需更换请使用 oxriftctl edit");
            }
            for id in assigned {
                seen.remove(id);
            }
        }
    }
    numbers.retain(|id| seen.contains(id));
    if numbers.is_empty() {
        return Ok(None);
    }

    let base = if name.is_empty() { "panel" } else { name };
    let mut name = base.to_owned();
    let mut suffix = 1;
    while config.remote_configs.contains_key(&name) || config.config_files.contains_key(&name) {
        suffix += 1;
        name = format!("{base}_{suffix}");
    }
    let (interface, secret, target) = match kind {
        Panel::V2node => ("v2node", "token", format!("node_ids: {numbers:?}")),
        Panel::Xbnode => ("xbnode", "token", format!("machine_id: {}", numbers[0])),
        Panel::XbnodeNode => ("xbnode", "token", format!("node_ids: {numbers:?}")),
        Panel::Ppanel => ("ppanel", "secret_key", format!("server_ids: {numbers:?}")),
    };
    let mut fields = vec![
        format!("interface: {interface}"),
        format!("url: {}", serde_json::to_string(url)?),
        format!("{secret}: {}", serde_json::to_string(key)?),
        target,
    ];
    match kind {
        Panel::Xbnode => fields.push("mode: machine".to_owned()),
        Panel::XbnodeNode => fields.push("mode: node".to_owned()),
        _ => {}
    }
    insert(source, &name, &fields).map(Some)
}

fn validate_rewritten(source: &str) -> Result<()> {
    crate::parse_main(source, std::path::Path::new("oxrift.yaml"))?;
    Ok(())
}

// Local disable/enable for Xboard node mode. This command intentionally
// rewrites the YAML document in canonical form; callers should back up the
// configuration first.
pub fn set_node_disabled(
    source: &str,
    binding: &str,
    node_id: u64,
    disabled: bool,
) -> Result<String> {
    ensure!(node_id > 0, "node ID must be positive");
    ensure!(!binding.is_empty(), "binding name is empty");
    let config: Config = yaml_serde::from_str(source.trim_start_matches('\u{feff}'))?;
    let mode = config.remote_configs.get(binding).with_context(|| {
        format!("unknown remote_configs binding {binding:?}")
    })?;
    let RemoteConfig::Xbnode(XboardMode::Node(panel)) = mode else {
        bail!("binding {binding:?} is not an xbnode node-mode panel");
    };
    ensure!(
        panel.node_ids.contains(&node_id),
        "node ID {node_id} is not assigned to binding {binding:?}"
    );
    let mut root: Value = yaml_serde::from_str(source.trim_start_matches('\u{feff}'))?;
    let map = root
        .as_mapping_mut()
        .context("configuration root must be a mapping")?;
    let panels = map
        .get_mut("remote_configs")
        .and_then(Value::as_mapping_mut)
        .context("missing remote_configs mapping")?;
    let panel = panels
        .get_mut(binding)
        .and_then(Value::as_mapping_mut)
        .with_context(|| format!("missing binding {binding:?}"))?;
    let mut ids: Vec<u64> = match panel.get("disabled_node_ids") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Sequence(values)) => values
            .iter()
            .map(|value| {
                value
                    .as_u64()
                    .context("invalid disabled_node_ids entry")
            })
            .collect::<Result<_>>()?,
        Some(_) => bail!("invalid disabled_node_ids"),
    };
    ids.retain(|id| *id != node_id);
    if disabled {
        ids.push(node_id);
    }
    ids.sort_unstable();
    ids.dedup();
    if ids.is_empty() {
        panel.remove("disabled_node_ids");
    } else {
        let values = ids
            .into_iter()
            .map(|id| yaml_serde::to_value(id).map_err(anyhow::Error::from))
            .collect::<Result<Vec<_>>>()?;
        panel.insert(
            Value::String("disabled_node_ids".into()),
            Value::Sequence(values),
        );
    }
    let text = yaml_serde::to_string(&root)?;
    validate_rewritten(&text)?;
    Ok(text)
}

pub fn remove_binding(source: &str, binding: &str) -> Result<String> {
    ensure!(!binding.is_empty(), "binding name is empty");
    let config: Config = yaml_serde::from_str(source.trim_start_matches('\u{feff}'))?;
    ensure!(
        config.remote_configs.contains_key(binding),
        "unknown remote_configs binding {binding:?}"
    );
    let mut root: Value = yaml_serde::from_str(source.trim_start_matches('\u{feff}'))?;
    let map = root
        .as_mapping_mut()
        .context("configuration root must be a mapping")?;
    let panels = map
        .get_mut("remote_configs")
        .and_then(Value::as_mapping_mut)
        .context("missing remote_configs mapping")?;
    panels
        .remove(binding)
        .with_context(|| format!("missing binding {binding:?}"))?;
    let text = yaml_serde::to_string(&root)?;
    validate_rewritten(&text)?;
    Ok(text)
}

// Keep all existing YAML bytes, including comments. Only accept an insertion
// if the parsed document differs by exactly the requested binding.
fn insert(source: &str, name: &str, fields: &[String]) -> Result<String> {
    let mut expected: Value = yaml_serde::from_str(source.trim_start_matches('\u{feff}'))?;
    let new_section = expected.get("remote_configs").is_none();
    let empty = expected["remote_configs"]
        .as_mapping()
        .is_none_or(|map| map.is_empty());
    let mapping = format!("{{{}}}", fields.join(", "));
    expected["remote_configs"][name] = yaml_serde::from_str(&mapping)?;
    let name = serde_json::to_string(name)?;
    let newline = if source.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let text = source.trim_start_matches('\u{feff}');
    let root = content(text);
    let mut positions = Vec::new();
    if new_section {
        positions.push(root);
    } else {
        for (index, _) in text.match_indices("remote_configs") {
            let tail = &text[index + "remote_configs".len()..];
            if let Some(value) = tail
                .trim_start_matches(['\'', '"'])
                .trim_start()
                .strip_prefix(':')
            {
                positions.push(content(value));
            }
        }
    }
    for value in positions {
        let offset = source.len() - value.len();
        let (index, snippet) = if value.starts_with('{') {
            let entry = format!("{name}: {mapping}");
            let snippet = if new_section {
                format!("remote_configs: {{{entry}}}, ")
            } else if empty {
                entry
            } else {
                format!("{entry}, ")
            };
            (offset + 1, snippet)
        } else {
            let before = &source[..offset];
            let indent = before.len() - before.trim_end_matches(' ').len();
            let pad = " ".repeat(indent);
            let (header, pad) = if new_section {
                (format!("{pad}remote_configs:{newline}"), format!("{pad}  "))
            } else {
                (String::new(), pad)
            };
            let mut entry = format!("{header}{pad}{name}:{newline}");
            for field in fields {
                entry.push_str(&format!("{pad}  {field}{newline}"));
            }
            (offset - indent, entry)
        };
        let mut result = source.to_owned();
        result.insert_str(index, &snippet);
        if yaml_serde::from_str::<Value>(result.trim_start_matches('\u{feff}'))
            .is_ok_and(|v| v == expected)
        {
            return Ok(result);
        }
    }
    None.context("cannot safely insert the panel into the YAML mapping")
}

fn content(mut text: &str) -> &str {
    loop {
        text = text.trim_start();
        if text.starts_with(['#', '%']) || text.starts_with("---\n") || text.starts_with("---\r\n")
        {
            text = text.split_once('\n').map_or("", |(_, tail)| tail);
        } else {
            return text;
        }
    }
}
