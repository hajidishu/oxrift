# Oxrift

Oxrift 是一个用 Rust 编写特化多用户性能和单节点多实例功能的代理核心，支持包括vless、anytls在内的多种代理协议。

| 功能 | 配置文档 |
| --- | --- |
| 代理协议 | Mixed、HTTP、SOCKS5、VLESS、VMess、Trojan、Shadowsocks、AnyTLS、Mieru、Hysteria2、TUIC、Snell、MASQUE、NaïveProxy。WireGuard 和 ShadowsocksR 支持双向代理，SSH 支持出站。见[入站](docs/inbounds/README.md)和[出站](docs/outbounds/README.md)。 |
| 传输与安全 | RAW (TCP)、WebSocket、HTTPUpgrade、HTTP/2、gRPC、QUIC、XHTTP、mKCP，以及 TLS 和 REALITY。各协议支持的组合见[传输](docs/transports/README.md)和[安全设置](docs/security/README.md)。 |
| 本机接入 | [HTTP 和 Windows 系统代理](docs/system-proxy.md)、[Windows/Linux TUN](docs/inbounds/tun.md) 和 [Fake-IP](docs/dns.md#tun-dns-和-fake-ip)。 |
| 路由与 DNS | 按域名、IP、来源和端口分流，支持规则组合、GeoSite、GeoIP 和自定义 DNS 上游。见[路由](docs/routing.md)、[Geo 数据](docs/geodata.md)和 [DNS](docs/dns.md)。 |
| 面板托管 | 通过 [V2Node](docs/panels/v2node.md) 、[Xboard 机器模式](docs/panels/xbnode.md) 或 [PPanel](docs/panels/ppanel.md) 同步节点和用户，并上报流量。本定制分支另支持 [Xboard 普通节点模式（无需机器）](docs/xboard-node.md)。 |

## Linux 一键安装

适用于使用 systemd 的 x86_64 或 ARM64 Linux，要求 glibc 2.35 或更新版本。用 root 执行下面任意一条命令。下载脚本需要 curl 或 wget，脚本通过 apt-get、dnf 或 yum 自动补装缺失的依赖。面板配置由 Oxrift 内核直接处理。

**安装或更新**

```bash
(curl -fsSLo oxrift-install.sh https://raw.githubusercontent.com/hajidishu/oxrift/main/scripts/install.sh || wget -qO oxrift-install.sh https://raw.githubusercontent.com/hajidishu/oxrift/main/scripts/install.sh) && bash oxrift-install.sh
```

**[V2Node](docs/panels/v2node.md)**，填写节点 ID，多个 ID 用英文逗号分隔

```bash
(curl -fsSLo oxrift-install.sh https://raw.githubusercontent.com/hajidishu/oxrift/main/scripts/install.sh || wget -qO oxrift-install.sh https://raw.githubusercontent.com/hajidishu/oxrift/main/scripts/install.sh) && bash oxrift-install.sh --interface v2node --api-host 'https://panel.example.com' --node-id '12,13' --api-key '节点通讯密钥'
```

**[XBNode](docs/panels/xbnode.md)**，填写 Xboard 机器 ID 和机器 Token

```bash
(curl -fsSLo oxrift-install.sh https://raw.githubusercontent.com/hajidishu/oxrift/main/scripts/install.sh || wget -qO oxrift-install.sh https://raw.githubusercontent.com/hajidishu/oxrift/main/scripts/install.sh) && bash oxrift-install.sh --interface xbnode --api-host 'https://panel.example.com' --machine-id 7 --api-key '机器 Token'
```

**Xboard 普通节点（定制分支）**，仅需面板地址、全局 `server_token` 和一个或多个 `node_id`，不创建机器、不用机器 Token；未传 `--api-key` 时隐藏输入。详见 [Xboard 普通节点说明](docs/xboard-node.md)。

```bash
bash scripts/install.sh --interface xbnode --api-host 'https://panel.example.com' --node-id '12,13'
```

**[PPanel](docs/panels/ppanel.md)**，填写节点 API 基础地址、服务器 ID 和节点密钥

```bash
(curl -fsSLo oxrift-install.sh https://raw.githubusercontent.com/hajidishu/oxrift/main/scripts/install.sh || wget -qO oxrift-install.sh https://raw.githubusercontent.com/hajidishu/oxrift/main/scripts/install.sh) && bash oxrift-install.sh --interface ppanel --api-host 'https://panel.example.com' --server-id '3,4' --api-key '节点密钥'
```

安装脚本会保留已有配置，启用开机自启并重启服务。默认使用 root 运行，不创建系统用户。首次安装如果没有指定面板，服务会等待配置。可继续添加面板或配置[本地代理](docs/configuration.md)。

### 管理服务

运行 `oxriftctl` 打开数字菜单，也可以直接执行命令。

| 命令 | 作用 |
| --- | --- |
| `oxriftctl edit` | 菜单第 0 项。用 vim 打开 `/etc/oxrift/oxrift.yaml`，没有 vim 时用 vi。正常退出编辑器后立即重启，即使未修改配置 |
| `oxriftctl check` | 检查当前配置 |
| `oxriftctl start` / `stop` / `restart` | 启动、停止、重启 |
| `oxriftctl status` / `log` | 查看服务状态或跟踪同步日志 |
| `oxriftctl enable` / `disable` | 开启或取消开机自启 |
| `oxriftctl version` | 查看内核版本 |
| `oxriftctl update` | 更新到最新正式版并启动服务，可在后面指定版本，如 `v0.0.7` |
| `oxriftctl uninstall` | 打开卸载确认菜单 |

卸载时选 `1` 或直接回车取消。选 `2` 移除服务、内核和管理工具，保留配置和缓存。选 `3` 还会永久删除整个 `/etc/oxrift/` 目录，包括证书、私钥和未上报的流量记录。

### 在同一台服务器接入多个面板

直接执行上面对应面板的一键安装命令。指定旧版本时，目标内核需要支持 `config add`，否则脚本会停止并保留原配置。首次执行会创建主配置，以后执行会在 `remote_configs` 中自动追加实例。每次执行都会安装指定版本（默认最新版）并重启服务，已有连接会中断。

脚本按接口、面板地址和单个 ID 去重。已有节点 `12,13` 时，再传入 `13,14` 只会新增 `14`。其他面板可以使用相同 ID。重复传入已有 ID 时保留原密钥，更换密钥请用 `oxriftctl edit`。

实例名默认使用 `panel`、`panel_2` 等，也可以用 `--name hk` 自定义名称。重名时自动添加数字后缀。运行 `oxriftctl log` 查看面板同步结果。

## 手动运行

从 v0.0.2 起，可以在 [GitHub Releases](https://github.com/hajidishu/oxrift/releases) 直接下载对应系统的可执行文件。Linux 下载后要赋予执行权限，例如 `chmod +x oxrift-linux-amd64`。Windows 使用 `oxrift-windows-amd64.exe`。项目和第三方许可证可在发布页单独下载。

也可以在仓库根目录用 Rust 1.92 或更新版本编译。构建 AWS-LC 的 TLS 组件需要 C/C++ 工具链、CMake 和 libclang。Windows 如果找不到 libclang，请将 `LIBCLANG_PATH` 指向包含 `libclang.dll` 的目录。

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

在配置文件所在目录运行程序。例如在 Linux x86_64 上运行 `./oxrift-linux-amd64 run --config oxrift.yaml`，在 Windows PowerShell 中运行 `.\oxrift-windows-amd64.exe run --config oxrift.yaml`。如果是从源码编译，仓库根目录下的可执行文件路径如下。

```sh
./target/release/oxrift run --config oxrift.yaml
```

把应用的 SOCKS5 代理地址设为 `127.0.0.1:1080`。此示例的流量默认直连。要经远程代理转发，在 `config.yaml` 中添加[出站](docs/outbounds/README.md)，并在[路由](docs/routing.md)中将其设为默认出站。

## 配置文档

- [在线文档](https://hajidishu.github.io/oxrift/)
- [配置参考](docs/configuration.md) · [服务端与客户端示例](docs/configuration-example.md)
- [V2Node 面板接入](docs/panels/v2node.md) · [Xboard 机器模式](docs/panels/xbnode.md) · [Xboard 普通节点模式](docs/xboard-node.md) · [PPanel 接入](docs/panels/ppanel.md) · [VLESS](docs/inbounds/vless.md) · [VMess](docs/inbounds/vmess.md)
- [待办功能](docs/TODO.md)
