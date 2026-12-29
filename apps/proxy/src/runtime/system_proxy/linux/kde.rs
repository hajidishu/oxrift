use super::{Desktop, Target, run};
use anyhow::Result;
const KEYS: [&str; 6] = [
    "httpProxy",
    "httpsProxy",
    "socksProxy",
    "ReversedException",
    "NoProxyFor",
    "ProxyType",
];
const ABSENT: &str = "__oxrift_absent_83df__";
fn tool(d: Desktop, action: &str) -> String {
    format!("k{action}config{}", if d == Desktop::Kde6 { 6 } else { 5 })
}
pub(super) fn detect() -> Result<Desktop> {
    let first = if std::env::var("KDE_SESSION_VERSION").as_deref() == Ok("5") {
        Desktop::Kde5
    } else {
        Desktop::Kde6
    };
    for d in [first, Desktop::Kde6, Desktop::Kde5] {
        if run(&tool(d, "read"), &["--help"]).is_ok() && run(&tool(d, "write"), &["--help"]).is_ok()
        {
            return Ok(d);
        }
    }
    anyhow::bail!("KDE requires kreadconfig and kwriteconfig")
}
const PREFIX: [&str; 5] = ["--file", "kioslaverc", "--group", "Proxy Settings", "--key"];
pub(super) fn read(d: Desktop) -> Result<Vec<String>> {
    KEYS.iter()
        .map(|key| {
            let mut args = PREFIX.to_vec();
            args.extend([*key, "--default", ABSENT]);
            run(&tool(d, "read"), &args)
        })
        .collect()
}
pub(super) fn write(d: Desktop, index: usize, value: &str) -> Result<()> {
    let mut args = PREFIX.to_vec();
    args.push(KEYS[index]);
    if value == ABSENT {
        args.push("--delete")
    } else {
        args.extend(["--", value]);
    }
    run(&tool(d, "write"), &args)?;
    Ok(())
}
pub(super) fn desired(target: &Target) -> Vec<String> {
    let endpoint = format!("http://{}", target.address);
    vec![
        endpoint.clone(),
        endpoint,
        String::new(),
        "false".into(),
        target.bypass.join(","),
        "1".into(),
    ]
}
