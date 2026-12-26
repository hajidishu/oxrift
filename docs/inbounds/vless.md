# VLESS 入站

以下片段放在代理配置文件中。见[入站通用字段](README.md)。

```yaml
inbounds:
  edge:  # “edge”为可自定义的入站名
    protocol: vless
    # wrapper:  # 可选，仅用于 RAW TCP
    #   type: shadowtls
    #   password: "replace-with-shadowtls-password"
    #   handshake_server: "www.example.com:443"
    listen: "127.0.0.1:10443"
    user_set: edge_users  # 引用下方同名用户集合
    transport: { type: raw }
    security:
      type: tls
      certificate_file: "./certs/edge.crt"
      private_key: { file: "./certs/edge.key" }
    decryption: none  # 可替换为 VLESS Encryption 服务端配置
    udp_over_tcp: false
    multiplex:
      enabled: false
      protocols: [h2mux, smux, yamux]
      max_streams_per_connection: 16
      require_padding: false

user_sets:
  edge_users:  # “edge_users”为可自定义的用户集合名
    alice:  # “alice”为可自定义的用户名
      uuid: "4b39503a-89ba-4e56-912b-99a97345983a"  # 替换为用户 UUID
      # speed_limit: "100Mbps"  # 可选，用户速率上限
      # device_limit: 2  # 可选，同时在线的来源 IP 数上限
      # flow: xtls-rprx-vision  # 可选，Vision 用户的 TCP 使用自身转发流程
```

| 字段 | 说明 |
| --- | --- |
| `wrapper` | 可选。[ShadowTLS v3](../wrappers/shadowtls.md#入站) 仅支持 RAW TCP，不能搭配 REALITY。 搭配 Vision 时需启用 VLESS Encryption。 |
| `protocol` | 填 `vless`，使用 VLESS 协议。 |
| `listen` | 必填，监听地址和端口。 |
| `udp_over_tcp` | 可选，默认关闭。见 [UDP over TCP](#udp-over-tcp)。 |
| `user_set` | 必填。引用本地用户集合。 |
| `decryption` | 可选。VLESS Encryption 配置字符串。省略或填 `none` 时关闭。 |
| `uuid` | 每个用户必填。填写 UUID 。 |
| `flow` | 用户可选字段。填写 `xtls-rprx-vision` 时，TCP 客户端须填写相同值。可以启用 `decryption`，也可以用 [RAW](../transports/raw.md) 搭配 [TLS 1.3](../security/tls.md) 或 [REALITY](../security/reality.md)。 |
| `transport` | 示例使用 [RAW](../transports/raw.md)，其他写法见 [VLESS 传输组合](../transports/README.md#vless-组合)。 |
| `security` | 示例使用 [TLS 入站](../security/tls.md#入站)，也可按传输组合选择 [REALITY](../security/reality.md#入站)。 |
| `multiplex` | 可选。普通 VLESS 入站可接受[多路复用](#多路复用)。 |

UDP 请求可以使用原生数据报或 XUDP。两种方式都使用入站的用户认证和路由配置。

带 Global ID 的 XUDP 会话在承载断开后最多保留 30 秒，受空闲超时限制。已认证用户、来源 IP、目标和所选出站都相同时，新承载可以复用原来的 UDP 源端口。

VLESS Encryption 支持 `native`、`xorpub`、`random`，认证密钥可选 X25519、ML-KEM-768 或两者的组合。可用 Xray 的 `vlessenc` 生成参数。服务端填 `0s` 时只允许 1-RTT，填写带秒单位的正数或范围时允许客户端复用票据。生成的服务端配置字符串填入 `decryption`。

## UDP over TCP

`udp_over_tcp: true` 允许客户端用 TCP 承载 UDP 报文，支持 UoT v1、v2 固定目标和 v2 多目标。默认 `false`。同一入站仍接受普通 TCP和原生 UDP，UDP 按每个报文的实际目标选路。 Vision 用户的 UDP 使用 XUDP。

## 多路复用

`multiplex.enabled: true` 时接受普通连接和 sing-mux TCP 子流。每条子流按自己的目标选路，并计入并发上限。

| 字段 | 说明 |
| --- | --- |
| `multiplex.enabled` | 默认 `false`。 |
| `multiplex.protocols` | 允许的模式，默认接受 `h2mux`、`smux` v1 和 `yamux`。 |
| `multiplex.max_streams_per_connection` | 每条承载连接允许的活跃子流数，默认 16，范围 1–128。 |
| `multiplex.require_padding` | 默认 `false`。开启后要求客户端使用 sing-mux 填充。 |

使用 `smux` v1 时，缓冲持续积压的慢子流可能被关闭。Mihomo 可通过 `smux.only-tcp: true` 保留协议原来的 UDP 路径。用 sing-box 的 Mux 出站连接时可设置 `network: tcp`。 [Mihomo Mux](https://wiki.metacubex.one/en/config/proxies/#smux) · [sing-box](https://sing-box.sagernet.org/configuration/outbound/vless/#network)

Vision 用户的 TCP 使用自身的转发流程。
