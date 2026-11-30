mod runtime;

use std::{env, path::Path};

use anyhow::{Context, Result, ensure};

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let command = args
        .next()
        .context("usage: oxrift run|check --config FILE")?;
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
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    let (config, manual) = proxy_config::load(path)?;
    let prepared = runtime::prepare(config, manual, base)
        .await
        .with_context(|| format!("prepare {}", path.display()))?;
    if command == "check" {
        println!("configuration is valid");
        return Ok(());
    }
    ensure!(command == "run", "expected run or check");
    runtime::run(prepared).await
}
