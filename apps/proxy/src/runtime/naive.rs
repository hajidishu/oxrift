use std::{collections::BTreeMap, fs::File, io::Read, path::Path, sync::Arc};

use anyhow::{Context, Result, ensure};
use proxy_config::{LocalUser, NaiveInbound, Security};
use proxy_core::{
    protocol::naive::{Forward, Server},
    users::{UserSpec, Users, synthetic_uid},
};
use tokio_util::sync::CancellationToken;

use super::{
    connections::{NodeState, Shared},
    parse_speed,
};

const HOMEPAGE_LIMIT: u64 = 64 * 1024;

pub(super) fn local(
    config: Option<NaiveInbound>,
    security: &Security,
    group: &BTreeMap<String, LocalUser>,
    users: &Users,
    base: &Path,
) -> Result<Arc<Server>> {
    let mut credentials = Vec::with_capacity(group.len());
    let mut specs = Vec::with_capacity(group.len());
    for (index, (username, user)) in group.iter().enumerate() {
        let uid = index as u64 + 1;
        let uuid = synthetic_uid(uid);
        let password = user
            .password
            .as_ref()
            .context("Naive user password is required")?
            .read(base)?;
        specs.push(UserSpec {
            uid,
            uuid,
            flow: None,
            speed_limit: user.speed_limit.as_deref().map_or(Ok(0), parse_speed)?,
            device_limit: user.device_limit.unwrap_or(0),
        });
        credentials.push((username.clone(), password, uuid));
    }
    let homepage = config
        .and_then(|config| config.homepage)
        .map(|name| {
            let path = base.join(name);
            let mut bytes = Vec::new();
            File::open(&path)
                .with_context(|| format!("read Naive homepage {}", path.display()))?
                .take(HOMEPAGE_LIMIT + 1)
                .read_to_end(&mut bytes)?;
            ensure!(
                bytes.len() as u64 <= HOMEPAGE_LIMIT,
                "Naive homepage exceeds 64 KiB"
            );
            std::str::from_utf8(&bytes).context("Naive homepage must be UTF-8 HTML")?;
            Ok::<_, anyhow::Error>(bytes)
        })
        .transpose()?;
    let server = Server::new(credentials, homepage, security, base)?;
    users.replace(specs)?;
    Ok(Arc::new(server))
}

pub(super) fn forward(node: &NodeState, shared: &Shared, stop: CancellationToken) -> Forward {
    Forward {
        inbound: node.name.clone(),
        router: node.router.clone(),
        users: node.users.clone(),
        permits: shared.permits.clone(),
        budget: shared.budget.clone(),
        handshake: shared.handshake,
        connect: shared.connect,
        idle: shared.idle,
        stop,
    }
}
