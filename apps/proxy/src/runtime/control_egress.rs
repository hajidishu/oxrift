use std::{
    net::Ipv4Addr,
    sync::{Arc, OnceLock},
};

use ::http::HeaderValue;
use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use proxy_config::Protocol;
use proxy_core::{dns::Resolver, routing::Router, users::Users};
use reqwest::{Proxy, Url};
use tokio::{
    net::TcpListener,
    task::{JoinHandle, JoinSet},
};
use uuid::Uuid;

use super::{
    connections::{NodeState, Shared},
    http,
};

pub(super) struct ControlEgress {
    address: Arc<OnceLock<Url>>,
    auth: HeaderValue,
}

impl ControlEgress {
    pub fn new() -> Self {
        let token = STANDARD.encode(format!("oxrift:{}", Uuid::new_v4()));
        let mut auth = HeaderValue::from_str(&format!("Basic {token}"))
            .expect("static proxy authorization format");
        auth.set_sensitive(true);
        Self {
            address: Arc::default(),
            auth,
        }
    }

    pub fn proxy(&self) -> Proxy {
        let address = self.address.clone();
        Proxy::custom(move |_| address.get().cloned()).custom_http_auth(self.auth.clone())
    }

    pub async fn start(self, shared: Arc<Shared>) -> Result<JoinHandle<()>> {
        // Reqwest performs the HTTP and TLS work. This authenticated loopback
        // listener supplies its sockets through the core's protected direct dialer.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let url = Url::parse(&format!("http://{}", listener.local_addr()?))?;
        self.address
            .set(url)
            .map_err(|_| anyhow::anyhow!("control-plane egress already started"))?;
        let node = Arc::new(NodeState::local(
            "control-egress".to_owned(),
            Protocol::Http,
            None,
            Arc::new(Users::default()),
            Arc::new(Router::direct(Resolver::default())),
        ));
        let auth = Arc::new(self.auth);
        Ok(tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    _ = shared.shutdown.cancelled() => break,
                    _ = tasks.join_next(), if !tasks.is_empty() => {},
                    connection = listener.accept() => match connection.context("accept control-plane HTTP") {
                        Ok((socket, peer)) => {
                            if tasks.len() >= 32 {
                                continue;
                            }
                            let shared = shared.clone();
                            let node = node.clone();
                            let auth = auth.clone();
                            tasks.spawn(async move {
                                if let Err(error) = http::serve(
                                    Box::new(socket), &node, &shared, peer, &shared.shutdown, Some(&auth),
                                ).await {
                                    log::debug!("control-plane egress: {error:#}");
                                }
                            });
                        }
                        Err(error) => {
                            log::warn!("{error:#}");
                            break;
                        }
                    }
                }
            }
        }))
    }
}
