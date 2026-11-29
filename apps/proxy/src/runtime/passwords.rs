use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use proxy_config::LocalUser;
use proxy_core::users::{UserSpec, Users, synthetic_uid};
use uuid::Uuid;

pub(super) fn local<const N: usize>(
    group: &BTreeMap<String, LocalUser>,
    users: &Users,
    base: &Path,
    hash: impl Fn(&str) -> [u8; N],
) -> Result<HashMap<[u8; N], Uuid>> {
    ensure!(!group.is_empty(), "user_set is empty");
    let mut passwords = HashMap::with_capacity(group.len());
    let mut specs = Vec::with_capacity(group.len());
    for (index, (name, user)) in group.iter().enumerate() {
        let password = user
            .password
            .as_ref()
            .with_context(|| format!("missing password for {name}"))?
            .read(base)?;
        ensure!(!password.is_empty(), "empty password for {name}");
        let uid = index as u64 + 1;
        let uuid = synthetic_uid(uid);
        ensure!(
            passwords.insert(hash(&password), uuid).is_none(),
            "duplicate password in user_set"
        );
        specs.push(UserSpec {
            uid,
            uuid,
            flow: None,
            speed_limit: user
                .speed_limit
                .as_deref()
                .map_or(Ok(0), super::parse_speed)?,
            device_limit: user.device_limit.unwrap_or(0),
        });
    }
    users.replace(specs)?;
    Ok(passwords)
}

pub(super) fn managed<const N: usize>(
    users: &Users,
    hash: impl Fn(&str) -> [u8; N],
) -> HashMap<[u8; N], Uuid> {
    users
        .active_specs()
        .into_iter()
        .map(|user| {
            let mut buffer = [0; 36];
            let password = user.uuid.hyphenated().encode_lower(&mut buffer);
            (hash(password), user.uuid)
        })
        .collect()
}
