use super::{Desktop, Target, run};
use anyhow::Result;
const KEYS: [(&str, &str); 8] = [
    (".http", "use-authentication"),
    (".http", "host"),
    (".http", "port"),
    (".https", "host"),
    (".https", "port"),
    (".socks", "host"),
    ("", "ignore-hosts"),
    ("", "mode"),
];
fn schema(desktop: Desktop, suffix: &str) -> String {
    let base = if desktop == Desktop::Cinnamon {
        "org.cinnamon.system.proxy"
    } else {
        "org.gnome.system.proxy"
    };
    format!("{base}{suffix}")
}
pub(super) fn detect(cinnamon: bool) -> Result<Desktop> {
    if cinnamon
        && run(
            "gsettings",
            &["get", &schema(Desktop::Cinnamon, ""), "mode"],
        )
        .is_ok()
    {
        return Ok(Desktop::Cinnamon);
    }
    run("gsettings", &["get", &schema(Desktop::Gnome, ""), "mode"])?;
    Ok(Desktop::Gnome)
}
pub(super) fn read(d: Desktop) -> Result<Vec<String>> {
    KEYS.iter()
        .map(|(suffix, key)| run("gsettings", &["get", &schema(d, suffix), key]))
        .collect()
}
pub(super) fn write(d: Desktop, index: usize, value: &str) -> Result<()> {
    let (suffix, key) = KEYS[index];
    run("gsettings", &["set", &schema(d, suffix), key, value])?;
    Ok(())
}
pub(super) fn desired(target: &Target) -> Vec<String> {
    let host = format!("'{}'", target.address.ip());
    let port = target.address.port().to_string();
    let ignore = if target.bypass.is_empty() {
        "@as []".into()
    } else {
        format!(
            "[{}]",
            target
                .bypass
                .iter()
                .map(|s| format!("'{s}'"))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    vec![
        "false".into(),
        host.clone(),
        port.clone(),
        host,
        port,
        "''".into(),
        ignore,
        "'manual'".into(),
    ]
}
