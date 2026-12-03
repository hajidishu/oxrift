# 全局配置

`oxrift.yaml` 配置 Oxrift 进程，并指定要加载的本地代理配置和远程配置。每个来源独立管理自己的入站、出站、路由、DNS 和用户。完整示例见 [两份配置文件](configuration-example.md)。

```yaml
schema_version: 2  # 固定字段，配置格式版本

logging:
  level: info  # 日志级别

limits:
  max_connections: 65536
  handshake_timeout: "5s"
  connect_timeout: "5s"
  idle_timeout: "5m"
  relay_buffer_budget: "128MiB"

relay:
  splice: false  # Linux 原始 TCP 零拷贝转发

config_files:
  personal: "./config.yaml"  # “personal”为可自定义的配置实例名

system_proxy:
  enabled: false  # Windows 上可设为 true，启用当前用户代理
  config: personal  # 引用 config_files 下的实例名
  inbound: local_http  # 引用该实例中的 HTTP 入站名

tun:
  enabled: false  # 是否启用 TUN
  config: personal  # 引用 config_files 下的实例名
  inbound: local_tun  # 引用该实例中的 TUN 入站名
  # wintun_dll: "./drivers/wintun.dll"  # 可选，Windows 的 DLL 文件路径

remote_configs:
  airport_a:  # “airport_a”为可自定义的面板连接名
    interface: v2node  # 远程配置接口
    url: "https://panel-a.example.net"
    token: AIRPORT_A_NODE_TOKEN  # 替换为实际的面板密钥
    node_ids: [12, 13]
    max_user_staleness: "30m"  # 可选，旧用户名单可用时长
```

| 字段 | 说明 |
| --- | --- |
| `schema_version` | 必填，填写 `2`。 |
| `logging.level` | 默认 `info`。可选 `error`、`warn`、`info`、`debug`、`trace`。 |
| `limits.max_connections` | 进程并发连接上限，默认 `65536`。 |
| `limits.handshake_timeout` | 入站握手超时，默认 `"5s"`。 |
| `limits.connect_timeout` | 出站连接超时，默认 `"5s"`。 |
| `limits.idle_timeout` | 连接空闲回收时间，默认 `"5m"`。 |
| `limits.relay_buffer_budget` | 进程转发缓冲总预算，默认 `"128MiB"`。 |
| `relay.splice` | 默认 `false`。设为 `true` 时，Linux 上符合条件的原始 TCP 连接使用 `splice()`。适用范围见 [TCP 转发](#tcp-转发)。 |
| `config_files` | 可选。键为自定义实例名，值为[本地代理配置文件](configuration-example.md#configyaml)的路径。 |
| `system_proxy` | 可选，默认关闭。见 [系统代理](system-proxy.md)。 |
| `tun` | 可选，默认关闭。见 [TUN 入站](inbounds/tun.md)。 |
| `remote_configs` | 可选。键为自定义连接名，每个连接填写 `interface` 和该接口的连接参数。 |
| `remote_configs.<连接名>.interface` | 每个远程连接必填。接口 `v2node` 的 `url`、`token`、`node_ids` 等字段见 [V2Node 配置](panels/v2node.md)。 |

`config_files` 和 `remote_configs` 可以分别填写，也可以同时使用。两项均省略或为空时，Oxrift 记录一条 WARN 并继续运行。每张表内的名称须唯一。

相对路径从声明它的 YAML 文件所在目录算起。

## TCP 转发

`relay.splice` 适用于两端都是原始 TCP 套接字的 REDIRECT、TPROXY、SOCKS5 和 HTTP CONNECT 转发。RAW + TLS/REALITY 的 VLESS Vision 在对应方向完成切换并排空已读取的数据后，也可在原始 TCP 套接字之间使用。每个方向先缓冲转发 32 KiB，再尝试创建管道。零拷贝管道使用转发缓冲预算。资源不足、需要协议处理或限速的会话使用普通缓冲转发。

## 检查与启动

```sh
oxrift check --config oxrift.yaml
oxrift run --config oxrift.yaml
```

`check` 会检查各本地代理文件中重复或重叠的监听地址。实际端口是否空闲，以及面板节点的监听地址，由 `run` 检查。

## 代理配置专题

- [入站通用字段](inbounds/README.md) · [出站通用字段](outbounds/README.md)
- [路由](routing.md) · [DNS](dns.md) · [GeoSite 和 GeoIP](geodata.md) · [规则提供者](rule-providers.md)
- [传输配置](transports/README.md) · [安全设置](security/README.md) · [多路复用](multiplex.md)

规划中的功能见[代理提供者](proxy-providers.md)和[出站组](outbound-groups.md)。
