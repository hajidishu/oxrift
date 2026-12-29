use super::*;
use std::time::Duration;
use tokio::time::timeout;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Version,
    Submit {
        request_id: String,
        requests: Vec<Value>,
        concurrency: Option<usize>,
    },
    Poll {
        request_id: String,
    },
    Cancel {
        request_id: String,
    },
    SetDefaultOutbound {
        config: String,
        outbound: String,
    },
    SetInterruptExistingConnections {
        config: String,
        enabled: bool,
    },
    SelectOutbound {
        config: String,
        group: String,
        member: String,
    },
    OutboundGroups {
        config: String,
    },
    TestGroup {
        config: String,
        group: String,
    },
    OutboundHealth {
        config: String,
    },
    ClearClosed {
        config: String,
    },
    Connections {
        #[serde(default)]
        closed: bool,
        config: String,
        #[serde(default)]
        after: u64,
    },
    Close {
        config: String,
        id: Option<u64>,
        outbound: Option<String>,
        #[serde(default)]
        all: bool,
    },
    Events,
    NetworkChanged,
    SetSystemProxy {
        enabled: bool,
        config: Option<String>,
        inbound: Option<String>,
        bypass: Option<Vec<String>>,
    },
    SystemProxyStatus,
    LogLevel {
        level: proxy_config::LogLevel,
    },

    Status,
    Start {
        input: Input,
    },
    Stop,
    Validate {
        input: Input,
    },
    Reload {
        config: String,
        yaml: Option<String>,
    },
    ClearDns {
        config: String,
    },
    RouteTest {
        config: String,
        host: String,
        port: u16,
        network: Option<String>,
        source: Option<std::net::SocketAddr>,
        inbound: Option<String>,
        sniffed: Option<String>,
        protocol: Option<proxy_config::SniffProtocol>,
    },
    DnsTest {
        config: String,
        nameserver: Option<String>,
        host: String,
    },
    TcpPing {
        host: String,
        port: u16,
    },
    UrlTest {
        config: String,
        outbound: String,
        url: String,
    },
    HttpRequest {
        config: String,
        outbound: String,
        url: String,
    },
}
#[derive(Default)]
pub struct Controller {
    stopped: bool,
    jobs: jobs::Jobs,
    instance: Option<Instance>,
    packets: Option<Arc<PacketPort>>,
    external: bool,
    #[cfg(unix)]
    fd: Option<std::os::fd::OwnedFd>,
}
impl Controller {
    pub fn stop_requested(&self) -> bool {
        self.stopped
    }
    pub fn packets(&self) -> Option<Arc<PacketPort>> {
        self.packets.clone()
    }
    pub fn use_packet_port(&mut self) -> Result<()> {
        ensure!(self.instance.is_none(), "stop before setting TUN");
        #[cfg(unix)]
        {
            self.fd = None;
        }
        self.external = true;
        Ok(())
    }
    #[cfg(unix)]
    pub fn use_fd(&mut self, fd: std::os::fd::OwnedFd) -> Result<()> {
        ensure!(self.instance.is_none(), "stop before setting TUN");
        self.fd = Some(fd);
        self.external = true;
        Ok(())
    }

    pub async fn stop(&mut self) -> Result<()> {
        self.jobs.stop().await;
        self.packets = None;
        #[cfg(unix)]
        {
            self.fd = None;
        }
        self.external = false;
        if let Some(instance) = self.instance.take() {
            instance.stop().await?;
            crate::logging::event("stopped", "runtime stopped");
        }
        Ok(())
    }
    fn live(&mut self) -> Result<&mut Live> {
        self.instance
            .as_mut()
            .filter(|i| i.running())
            .and_then(|i| i.live.as_mut())
            .context("runtime is stopped")
    }
    fn router(&mut self, name: &str) -> Result<Arc<Router>> {
        Ok(self
            .live()?
            .sources
            .get(name)
            .context("unknown config")?
            .policy
            .borrow()
            .router
            .clone())
    }
    pub async fn request(&mut self, bytes: &[u8]) -> Value {
        self.stopped = false;
        let result = self.execute(bytes).await;
        if result.is_err() {
            crate::logging::event("error", "command failed");
        }
        match result {
            Ok(data) => json!({"ok":true,"data":data}),
            Err(error) => json!({"ok":false,"error":format!("{error:#}")}),
        }
    }
    async fn execute(&mut self, bytes: &[u8]) -> Result<Value> {
        ensure!(bytes.len() <= 16 * 1024 * 1024, "command exceeds 16 MiB");
        let command: Command = serde_json::from_slice(bytes)?;

        match command {
            Command::SetDefaultOutbound { config, outbound } => {
                self.router(&config)?.set_default_outbound(&outbound)?
            }
            Command::SetInterruptExistingConnections { config, enabled } => {
                self.router(&config)?.set_interrupt(enabled)
            }
            Command::SelectOutbound {
                config,
                group,
                member,
            } => self.router(&config)?.select_outbound(&group, &member)?,
            Command::OutboundGroups { config } => return Ok(groups::list(&self.router(&config)?)),
            Command::TestGroup { config, group } => self.router(&config)?.test_group(&group)?,
            Command::OutboundHealth { config } => {
                return Ok(groups::health(&self.router(&config)?));
            }
            Command::LogLevel { level } => crate::logging::level_filter(level),
            Command::SystemProxyStatus => return self.live()?.system_proxy.status().await,
            Command::SetSystemProxy {
                enabled,
                config,
                inbound,
                bypass,
            } => {
                let live = self.live()?;
                let target = if enabled {
                    let config = config.context("config is required")?;
                    let inbound = inbound.context("inbound is required")?;
                    let binding = live
                        .sources
                        .get(&config)
                        .context("unknown config")?
                        .senders
                        .get(&inbound)
                        .context("unknown inbound")?;
                    ensure!(!binding.updates.is_closed(), "listener unavailable");
                    let protocol = binding.updates.borrow().protocol;
                    Some(super::super::system_proxy::Target::new(
                        &config,
                        &inbound,
                        protocol,
                        binding.addr,
                        bypass.or_else(|| live.bypass.clone()),
                    )?)
                } else {
                    None
                };
                live.system_proxy.set(target).await?;
            }
            Command::NetworkChanged => {
                for source in self.live()?.sources.values() {
                    source.policy.borrow().router.resolver().clear_cache();
                }
                crate::logging::event("network_changed", "DNS cache cleared");
            }
            Command::Events => return Ok(crate::logging::events()),
            Command::ClearClosed { config } => {
                self.live()?
                    .sources
                    .get(&config)
                    .context("unknown config")?
                    .monitor
                    .clear_history();
            }
            Command::Connections {
                config,
                after,
                closed,
            } => {
                let source = self
                    .live()?
                    .sources
                    .get(&config)
                    .context("unknown config")?;
                return Ok(connections::list(&source.monitor, after, closed));
            }
            Command::Close {
                config,
                id,
                outbound,
                all,
            } => {
                ensure!(
                    usize::from(id.is_some()) + usize::from(outbound.is_some()) + usize::from(all)
                        == 1,
                    "specify id, outbound, or all"
                );
                let source = self
                    .live()?
                    .sources
                    .get(&config)
                    .context("unknown config")?;
                return Ok(json!({"closed":source.monitor.close(id,outbound.as_deref())}));
            }
            Command::Version => return Ok(json!({"version":env!("CARGO_PKG_VERSION"),"api":1})),
            Command::Status => {
                return Ok(self
                    .live()
                    .map(|live| live.status())
                    .unwrap_or_else(|_| json!({"running":false})));
            }
            Command::Start { input } => {
                ensure!(self.instance.is_none(), "already started");
                let mut prepared = input.prepare().await?;
                let mut packets = None;
                if self.external {
                    let tun = prepared
                        .tun
                        .as_mut()
                        .context("external TUN requires tun.enabled")?;
                    #[cfg(target_os = "linux")]
                    {
                        prepared.linux_bypass = false;
                    }
                    #[cfg(unix)]
                    if let Some(fd) = &self.fd {
                        tun.attach_fd(fd.try_clone()?)?;
                    } else {
                        packets = Some(tun.packets());
                    }
                    #[cfg(not(unix))]
                    {
                        packets = Some(tun.packets());
                    }
                }
                self.instance = Some(prepared.start().await?);
                crate::logging::level_filter(self.live()?.level);
                self.packets = packets;
                crate::logging::event("started", "runtime ready");
            }
            Command::Stop => {
                self.stop().await?;
                self.stopped = true;
            }
            Command::Validate { input } => {
                input.prepare().await?;
            }
            Command::Reload { config, yaml } => self.live()?.reload(&config, yaml).await?,
            Command::ClearDns { config } => self.router(&config)?.resolver().clear_cache(),
            Command::Submit {
                request_id,
                requests,
                concurrency,
            } => {
                ensure!(
                    (1..=1024).contains(&requests.len()),
                    "expected 1..1024 operations"
                );
                let batch = requests.len() > 1;
                let mut work = Vec::with_capacity(requests.len());
                for request in requests {
                    let op = serde_json::from_value(request)?;
                    ensure!(
                        !batch || !matches!(op, Command::HttpRequest { .. }),
                        "submit http_request separately"
                    );
                    work.push(self.work(op)?);
                }
                return self.jobs.submit(request_id, work, concurrency.unwrap_or(8));
            }
            Command::Poll { request_id } => return self.jobs.poll(&request_id),
            Command::Cancel { request_id } => self.jobs.cancel(&request_id).await?,
            op => return self.work(op)?.await,
        }
        Ok(Value::Null)
    }

    fn work(&mut self, op: Command) -> Result<jobs::Work> {
        let limit = Duration::from_secs(15);
        let body = matches!(op, Command::HttpRequest { .. });
        match op {
            Command::RouteTest {
                config,
                host,
                port,
                network,
                source,
                inbound,
                sniffed,
                protocol,
            } => {
                let router = self.router(&config)?;
                let input = proxy_core::routing::diagnostics::Preview {
                    host,
                    port,
                    network: network.unwrap_or_else(|| "tcp".into()),
                    source: source.unwrap_or_else(|| ([127, 0, 0, 1], 0).into()),
                    inbound: inbound.unwrap_or_default(),
                    sniffed,
                    protocol,
                };
                Ok(Box::pin(async move {
                    let t = timeout(limit, router.preview(input)).await??;
                    let lookups:Vec<_>=t.lookups.iter().map(|l|json!({"rule":l.rule,"nameservers":l.nameservers,"addresses":l.addresses,"error":l.error})).collect();
                    let steps: Vec<_> = t
                        .steps
                        .iter()
                        .map(|(i, label, state)| json!({"rule":i,"label":label,"result":state}))
                        .collect();
                    Ok(
                        json!({"target":t.target,"action":t.action,"rule":t.rule,"rule_label":t.label,"outbound":t.outbound_path.last(),"outbound_path":t.outbound_path,"matched_addresses":t.matched_addresses,"lookups":lookups,"checked":t.checked,"steps":steps}),
                    )
                }))
            }
            Command::DnsTest {
                config,
                host,
                nameserver,
            } => {
                let router = self.router(&config)?;
                Ok(Box::pin(async move {
                    let start = Instant::now();
                    let ips = timeout(limit, router.resolver().lookup(&host, nameserver)).await??;
                    Ok(json!({"addresses":ips,"elapsed_ms":start.elapsed().as_millis()}))
                }))
            }
            Command::TcpPing { host, port } => {
                self.live()?;
                Ok(Box::pin(async move {
                    let start = Instant::now();
                    timeout(limit, proxy_core::network::outbound::tcp_host(&host, port)).await??;
                    Ok(json!({"elapsed_ms":start.elapsed().as_millis()}))
                }))
            }
            Command::UrlTest {
                config,
                outbound,
                url,
            }
            | Command::HttpRequest {
                config,
                outbound,
                url,
            } => {
                let router = self.router(&config)?;
                Ok(Box::pin(async move {
                    timeout(limit, probe::http(&router, &outbound, &url, body)).await?
                }))
            }
            _ => anyhow::bail!("operation cannot run in background"),
        }
    }
}
