<p align="center">
  <img src="docs/assets/logo.png" alt="Oxrift 图标" width="128" height="128">
</p>

# Oxrift

Oxrift 是一个用 Rust 编写的代理核心，面向多用户、高并发场景，关注长时间运行时的内存占用。一个进程可以同时运行本地代理、手动配置的节点和 V2Node 面板托管的节点。接入多个面板或加载多份本地配置时，各来源的用户、出站、路由和 DNS 独立管理。

| 功能 | 配置文档 |
| --- | --- |
| 代理协议 | SOCKS5、VLESS、VMess、Trojan、Shadowsocks、AnyTLS、Mieru、Hysteria2、TUIC。见[入站](docs/inbounds/README.md)和[出站](docs/outbounds/README.md)。 |
| 传输与安全 | RAW (TCP)、WebSocket、HTTPUpgrade、HTTP/2、gRPC、QUIC、XHTTP、mKCP，以及 TLS 和 REALITY。各协议支持的组合见[传输](docs/transports/README.md)和[安全设置](docs/security/README.md)。 |
| 路由与 DNS | 按域名、IP、来源和端口分流，支持规则组合、GeoSite、GeoIP 和自定义 DNS 上游。见[路由](docs/routing.md)、[Geo 数据](docs/geodata.md)和 [DNS](docs/dns.md)。 |
| 面板托管 | 通过 [V2Node 接口](docs/panels/v2node.md)同步节点和用户，并上报流量。 |

## 快速开始

准备 Rust 1.92 或更新版本，在仓库根目录构建。

```sh
cargo build --release --locked -p oxrift
```

在同一目录创建下面两个文件。`oxrift.yaml` 指定配置来源，`config.yaml` 定义代理行为。

**`oxrift.yaml`**

```yaml
schema_version: 2
config_files:
  personal: "./config.yaml"  # “personal”为可自定义的配置实例名
```

**`config.yaml`**

```yaml
inbounds:
  local:  # “local”为可自定义的入站名
    protocol: socks5
    listen: "127.0.0.1:1080"
```

先检查配置，再启动。Windows 上使用 `target\release\oxrift.exe`。

```sh
./target/release/oxrift check --config oxrift.yaml
./target/release/oxrift run --config oxrift.yaml
```

把应用的 SOCKS5 代理地址设为 `127.0.0.1:1080`。此示例的流量默认直连。要经远程代理转发，在 `config.yaml` 中添加[出站](docs/outbounds/README.md)，并在[路由](docs/routing.md)中将其设为默认出站。

## 配置文档

- [全局配置](docs/configuration.md) · [完整 YAML 示例](docs/configuration-example.md)
- [V2Node 面板接入](docs/panels/v2node.md) · [多路复用](docs/multiplex.md)
- [待办功能](docs/TODO.md)
