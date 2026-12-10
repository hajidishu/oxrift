use std::collections::HashMap;

use anyhow::{Context, Result};
use proxy_core::users::UserSpec;
use serde::Deserialize;
use uuid::Uuid;

use crate::UserList;

#[derive(Deserialize)]
pub(crate) struct UserResponse {
    users: Vec<RemoteUser>,
}

#[derive(Deserialize)]
struct RemoteUser {
    id: u64,
    uuid: String,
    speed_limit: Option<u32>,
    device_limit: Option<usize>,
}

impl UserResponse {
    pub(crate) fn decode(self) -> Result<UserList> {
        let mut specs = Vec::with_capacity(self.users.len());
        let mut password_overrides = HashMap::new();
        for user in self.users {
            let uuid: Uuid = user.uuid.parse().context("invalid panel user UUID")?;
            let mut canonical = [0; 36];
            if user.uuid.as_str() != uuid.hyphenated().encode_lower(&mut canonical) {
                // Classic Shadowsocks subscriptions use the original UUID string as a password.
                password_overrides.insert(uuid, user.uuid);
            }
            specs.push(UserSpec {
                uid: user.id,
                uuid,
                flow: None,
                speed_limit: user.speed_limit.unwrap_or(0),
                device_limit: user.device_limit.unwrap_or(0),
            });
        }
        Ok(UserList {
            specs,
            password_overrides,
        })
    }
}
