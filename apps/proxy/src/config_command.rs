use std::{
    ffi::OsString,
    fs,
    io::{self, Read, Write},
    path::PathBuf,
};

use anyhow::{Context, Result, bail, ensure};
use proxy_config::panel_edit::{Panel, add, remove_binding, set_node_disabled};

pub(crate) fn run(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    let command = args
        .next()
        .and_then(|value| value.into_string().ok())
        .context("expected config add|disable-node|enable-node|unbind")?;
    match command.as_str() {
        "add" => add_panel(args),
        "disable-node" => set_node_state(args, true),
        "enable-node" => set_node_state(args, false),
        "unbind" => unbind_panel(args),
        _ => bail!("expected config add|disable-node|enable-node|unbind"),
    }
}

fn read_config(path: &PathBuf) -> Result<String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(meta.is_file(), "expected a regular configuration file");
            Ok(fs::read_to_string(path)?)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            bail!("configuration file does not exist: {}", path.display())
        }
        Err(e) => Err(e.into()),
    }
}

fn write_config(path: &PathBuf, updated: &str) -> Result<()> {
    let mut temp = tempfile::NamedTempFile::new_in(path.parent().context("invalid path")?)?;
    temp.write_all(updated.as_bytes())?;
    proxy_config::load(temp.path())?;
    temp.persist(path)?;
    Ok(())
}

fn set_node_state(mut args: impl Iterator<Item = OsString>, disabled: bool) -> Result<()> {
    let mut path = None;
    let mut binding = None;
    let mut node_id = None;
    while let Some(flag) = args.next() {
        let flag = flag.to_str().context("invalid option")?;
        let value = args.next().context("missing option value")?;
        match flag {
            "--config" => path = Some(PathBuf::from(value)),
            "--binding" => {
                binding = Some(
                    value
                        .into_string()
                        .map_err(|_| anyhow::anyhow!("expected UTF-8"))?,
                )
            }
            "--node-id" => {
                let value = value
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("expected UTF-8"))?;
                node_id = Some(value.parse::<u64>().context("invalid node ID")?);
            }
            _ => bail!("unknown config option {flag}"),
        }
    }
    let path = path.context("missing --config")?;
    let binding = binding.context("missing --binding")?;
    let node_id = node_id.context("missing --node-id")?;
    let source = read_config(&path)?;
    let updated = set_node_disabled(&source, &binding, node_id, disabled)?;
    write_config(&path, &updated)?;
    println!(
        "{} node {node_id} in binding {binding}",
        if disabled { "disabled" } else { "enabled" }
    );
    Ok(())
}

fn unbind_panel(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    let mut path = None;
    let mut binding = None;
    while let Some(flag) = args.next() {
        let flag = flag.to_str().context("invalid option")?;
        let value = args.next().context("missing option value")?;
        match flag {
            "--config" => path = Some(PathBuf::from(value)),
            "--name" | "--binding" => {
                binding = Some(
                    value
                        .into_string()
                        .map_err(|_| anyhow::anyhow!("expected UTF-8"))?,
                )
            }
            _ => bail!("unknown config option {flag}"),
        }
    }
    let path = path.context("missing --config")?;
    let binding = binding.context("missing --name")?;
    let source = read_config(&path)?;
    let updated = remove_binding(&source, &binding)?;
    write_config(&path, &updated)?;
    println!("unbound panel {binding}");
    Ok(())
}

fn add_panel(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    let mut path = None;
    let (mut interface, mut url, mut name, mut key) =
        (String::new(), String::new(), String::new(), None);
    let mut ids = None;
    while let Some(flag) = args.next() {
        let flag = flag.to_str().context("invalid option")?;
        if flag == "--api-key-stdin" {
            ensure!(key.is_none(), "duplicate API key");
            let mut value = String::new();
            io::stdin().take(65537).read_to_string(&mut value)?;
            ensure!(value.len() <= 65536, "API key too long");
            key = Some(value.trim_end_matches(['\r', '\n']).to_owned());
            continue;
        }
        let value = args.next().context("missing option value")?;
        if flag == "--config" {
            path = Some(PathBuf::from(value));
            continue;
        }
        let value = value
            .into_string()
            .map_err(|_| anyhow::anyhow!("expected UTF-8"))?;
        match flag {
            "--interface" => interface = value,
            "--api-host" => url = value,
            "--name" => name = value,
            "--api-key" => ensure!(key.replace(value).is_none(), "duplicate API key"),
            "--node-id" | "--server-id" | "--machine-id" => {
                ensure!(ids.is_none(), "duplicate ID option");
                ids = Some((flag.to_owned(), value));
            }
            _ => bail!("unknown config add option"),
        }
    }
    let path = path.context("missing --config")?;
    let (flag, ids) = ids.context("missing ID option")?;
    let kind = match (interface.as_str(), flag.as_str()) {
        ("v2node", "--node-id") => Panel::V2node,
        ("ppanel", "--server-id") => Panel::Ppanel,
        ("xbnode", "--machine-id") => Panel::Xbnode,
        ("xbnode", "--node-id") => Panel::XbnodeNode,
        _ => bail!("invalid interface or ID option"),
    };
    let key = key.context("missing --api-key or --api-key-stdin")?;
    let source = match fs::symlink_metadata(&path) {
        Ok(_) => read_config(&path)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => "schema_version: 2\n".to_owned(),
        Err(e) => return Err(e.into()),
    };
    let Some(updated) = add(&source, kind, &url, &ids, &key, &name)? else {
        return Ok(());
    };
    write_config(&path, &updated)?;
    Ok(())
}
