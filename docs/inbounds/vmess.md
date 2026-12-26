# VMess 入站

在代理配置文件的 `inbounds` 下配置。

```yaml
inbounds:
  vmess_edge:  # “vmess_edge”为可自定义的入站名
    protocol: vmess
    # wrapper:  # 可选，仅用于 RAW TCP
    #   type: shadowtls
    #   password: "replace-with-shadowtls-password"
    #   handshake_server: "www.example.com:443"
    listen: "0.0.0.0:443"
    user_set: vmess_users  # 引用下方同名用户集合
    transport: { type: raw }
    security:
      type: tls
      certificate_file: "./certs/edge.crt"
      private_key:
        file: "./certs/edge.key"
    udp_over_tcp: false
    multiplex:
      enabled: false
      protocols: [h2mux, smux, yamux]
      max_streams_per_connection: 16
      require_padding: false

user_sets:
  vmess_users:  # “vmess_users”为可自定义的用户集合名
    alice:  # “alice”为可自定义的用户名
      uuid: "6150df68-2534-47d9-b580-cbda8cf744c3"
      # speed_limit: "100Mbps"  # 可选，用户速率上限
      # device_limit: 2  # 可选，同时在线的来源 IP 数上限
```

`user_set` 必填。每个用户填写唯一的 `uuid`。客户端使用 VMess AEAD，部分客户端的配置项为 `alterId: 0` 或 `alter_id: 0`。

使用 Xray 客户端时，从 `experiments` 移除 `AuthenticatedLength`。

| 字段 | 配置文档 |
| --- | --- |
| `wrapper` | 可选。[ShadowTLS v3](../wrappers/shadowtls.md#入站) 仅支持 RAW TCP，不能搭配 REALITY。 外层不加密业务数据，建议使用 VMess 加密。 |
| `protocol` | 填 `vmess`，使用 VMess 协议。 |
| `listen` | 必填，监听地址和端口。 |
| `udp_over_tcp` | 可选，默认关闭。见 [UDP over TCP](#udp-over-tcp)。 |
| `transport` | 示例使用 [RAW](../transports/raw.md)，可选类型见[传输配置](../transports/README.md)。 |
| `security` | 示例使用 [TLS 入站](../security/tls.md#入站)。 |
| `multiplex` | 可选，见[多路复用](#多路复用)。 |

支持 TCP、VMess 原生 UDP 和 XUDP 入站。使用 [V2Node](../panels/v2node.md) 托管时，UUID 由面板下发。

## UDP over TCP

`udp_over_tcp: true` 允许客户端用 TCP 承载 UDP 报文，支持 UoT v1、v2 固定目标和 v2 多目标。默认 `false`。同一入站仍接受普通 TCP和原生 UDP，UDP 按每个报文的实际目标选路。

## 多路复用

`multiplex.enabled: true` 时接受普通连接和 sing-mux TCP 子流。每条子流按自己的目标选路，并计入并发上限。

| 字段 | 说明 |
| --- | --- |
| `multiplex.enabled` | 默认 `false`。 |
| `multiplex.protocols` | 允许的模式，默认接受 `h2mux`、`smux` v1 和 `yamux`。 |
| `multiplex.max_streams_per_connection` | 每条承载连接允许的活跃子流数，默认 16，范围 1–128。 |
| `multiplex.require_padding` | 默认 `false`。开启后要求客户端使用 sing-mux 填充。 |

使用 `smux` v1 时，缓冲持续积压的慢子流可能被关闭。Mihomo 可通过 `smux.only-tcp: true` 保留协议原来的 UDP 路径。用 sing-box 的 Mux 出站连接时可设置 `network: tcp`。 [Mihomo Mux](https://wiki.metacubex.one/en/config/proxies/#smux) · [sing-box](https://sing-box.sagernet.org/configuration/outbound/vmess/#network)
