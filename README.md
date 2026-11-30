# Oxrift

Oxrift 是一个用 Rust 编写特化多用户性能和单节点多实例功能的代理核心，支持包括vless、anytls在内的多种代理协议。

| 功能 | 配置文档 |
| --- | --- |
| 代理协议 | SOCKS5、VLESS、VMess、Trojan、Shadowsocks、AnyTLS、Mieru、Hysteria2、TUIC。见[入站](docs/inbounds/README.md)和[出站](docs/outbounds/README.md)。 |
| 传输与安全 | RAW (TCP)、WebSocket、HTTPUpgrade、HTTP/2、gRPC、QUIC、XHTTP、mKCP，以及 TLS 和 REALITY。各协议支持的组合见[传输](docs/transports/README.md)和[安全设置](docs/security/README.md)。 |
| 路由与 DNS | 按域名、IP、来源和端口分流，支持规则组合、GeoSite、GeoIP 和自定义 DNS 上游。见[路由](docs/routing.md)、[Geo 数据](docs/geodata.md)和 [DNS](docs/dns.md)。 |
| 面板托管 | 通过 [V2Node 接口](docs/panels/v2node.md)同步节点和用户，并上报流量。 |

## Linux 一键安装

适用于运行 systemd 的 x86_64 和 ARM64 Linux，要求 glibc 2.35 或更新版本，并已安装 `curl`。用 root 用户执行下面的命令。

```bash
(
  set -e
  installer=$(mktemp)
  trap 'rm -f "$installer"' EXIT
  curl -fsSL --retry 3 https://github.com/hajidishu/oxrift/releases/latest/download/install.sh -o "$installer"
  bash "$installer"
)
```

脚本自动下载并校验当前版本的安装包，安装或更新 `oxrift`，并启动开机自启的 `oxrift.service`。重复运行会保留已有配置。首次安装会创建 `/etc/oxrift/oxrift.yaml`，填写 [本地配置文件](docs/configuration.md)或 [V2Node 面板](docs/panels/v2node.md)后运行 `systemctl restart oxrift`。用 `journalctl -u oxrift -f` 查看日志。

## 手动运行

可以从 [GitHub Releases](https://github.com/hajidishu/oxrift/releases) 下载适合系统的压缩包，也可以在仓库根目录用 Rust 1.92 或更新版本编译。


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

在配置文件所在目录运行 `oxrift run --config oxrift.yaml`。如果是从源码编译，仓库根目录下的可执行文件路径如下。

```sh
./target/release/oxrift run --config oxrift.yaml
```

把应用的 SOCKS5 代理地址设为 `127.0.0.1:1080`。此示例的流量默认直连。要经远程代理转发，在 `config.yaml` 中添加[出站](docs/outbounds/README.md)，并在[路由](docs/routing.md)中将其设为默认出站。

## 配置文档

- [全局配置](docs/configuration.md) · [完整 YAML 示例](docs/configuration-example.md)
- [V2Node 面板接入](docs/panels/v2node.md) · [多路复用](docs/multiplex.md)
- [待办功能](docs/TODO.md)
