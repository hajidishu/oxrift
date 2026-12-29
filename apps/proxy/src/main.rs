mod config_command;
mod ipc;
use oxrift::{logging, runtime};

use std::{env, path::Path};

use anyhow::{Context, Result, ensure};

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let command = args
        .next()
        .context("usage: oxrift run|check --config FILE")?;
    if command == "gui" {
        let address = match args.next() {
            None => None,
            Some(flag) if flag == "--connect" => Some(args.next().context("missing IPC endpoint")?),
            _ => anyhow::bail!("usage: oxrift gui [--connect ENDPOINT]"),
        };
        ensure!(args.next().is_none(), "unexpected argument");
        logging::init(proxy_config::LogLevel::Info)?;
        return ipc::serve(address.as_deref()).await;
    }
    if command == "config" {
        return config_command::run(args);
    }
    if command == "--version" || command == "-V" {
        println!("oxrift {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    ensure!(
        args.next().is_some_and(|argument| argument == "--config"),
        "expected --config FILE"
    );
    let path = args.next().context("missing config path")?;
    ensure!(args.next().is_none(), "unexpected argument");
    let path = Path::new(&path);
    proxy_core::security::init_crypto();
    let config = proxy_config::load(path)?;
    logging::init(config.logging.level)?;
    let prepared = runtime::prepare(config, path)
        .await
        .with_context(|| format!("prepare {}", path.display()))?;
    if command == "check" {
        println!("configuration is valid");
        return Ok(());
    }
    ensure!(command == "run", "expected run or check");
    runtime::run(prepared).await
}
