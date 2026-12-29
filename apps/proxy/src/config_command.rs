use std::{
    ffi::OsString,
    fs,
    io::{self, Read, Write},
    path::PathBuf,
};

use anyhow::{Context, Result, bail, ensure};
use proxy_config::panel_edit::{Panel, add};

pub(crate) fn run(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    ensure!(
        args.next().is_some_and(|v| v == "add"),
        "expected config add"
    );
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
        _ => bail!("invalid interface or ID option"),
    };
    let key = key.context("missing --api-key or --api-key-stdin")?;
    let source = match fs::symlink_metadata(&path) {
        Ok(meta) => {
            ensure!(meta.is_file(), "expected a regular configuration file");
            fs::read_to_string(&path)?
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => "schema_version: 2\n".to_owned(),
        Err(e) => return Err(e.into()),
    };
    let Some(updated) = add(&source, kind, &url, &ids, &key, &name)? else {
        return Ok(());
    };
    let mut temp = tempfile::NamedTempFile::new_in(path.parent().context("invalid path")?)?;
    temp.write_all(updated.as_bytes())?;
    proxy_config::load(temp.path())?;
    temp.persist(path)?;
    Ok(())
}
