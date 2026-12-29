use super::*;
use std::time::Duration;
use tokio::time::timeout;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Version,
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
    DnsTest {
        config: String,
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
    instance: Option<Instance>,
}
impl Controller {
    pub async fn stop(&mut self) -> Result<()> {
        if let Some(instance) = self.instance.take() {
            instance.stop().await?;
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
        let result = self.execute(bytes).await;
        match result {
            Ok(data) => json!({"ok":true,"data":data}),
            Err(error) => json!({"ok":false,"error":format!("{error:#}")}),
        }
    }
    async fn execute(&mut self, bytes: &[u8]) -> Result<Value> {
        ensure!(bytes.len() <= 16 * 1024 * 1024, "command exceeds 16 MiB");
        let command: Command = serde_json::from_slice(bytes)?;
        let start = Instant::now();
        let limit = Duration::from_secs(15);
        match command {
            Command::Version => return Ok(json!({"version":env!("CARGO_PKG_VERSION"),"api":1})),
            Command::Status => {
                return Ok(self
                    .live()
                    .map(|live| live.status())
                    .unwrap_or_else(|_| json!({"running":false})));
            }
            Command::Start { input } => {
                ensure!(self.instance.is_none(), "already started");
                self.instance = Some(input.prepare().await?.start().await?);
            }
            Command::Stop => self.stop().await?,
            Command::Validate { input } => {
                input.prepare().await?;
            }
            Command::Reload { config, yaml } => self.live()?.reload(&config, yaml).await?,
            Command::ClearDns { config } => self.router(&config)?.resolver().clear_cache(),
            Command::DnsTest { config, host } => {
                let ips = timeout(limit, self.router(&config)?.resolver().lookup(&host)).await??;
                return Ok(json!({"addresses":ips,"elapsed_ms":start.elapsed().as_millis()}));
            }
            Command::TcpPing { host, port } => {
                self.live()?;
                timeout(limit, proxy_core::network::outbound::tcp_host(&host, port)).await??;
                return Ok(json!({"elapsed_ms":start.elapsed().as_millis()}));
            }
            Command::UrlTest {
                config,
                outbound,
                url,
            } => {
                return timeout(
                    limit,
                    probe::http(self.router(&config)?.as_ref(), &outbound, &url, false),
                )
                .await?;
            }
            Command::HttpRequest {
                config,
                outbound,
                url,
            } => {
                return timeout(
                    limit,
                    probe::http(self.router(&config)?.as_ref(), &outbound, &url, true),
                )
                .await?;
            }
        }
        Ok(Value::Null)
    }
}
