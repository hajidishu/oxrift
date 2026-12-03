# VLESS 入站

以下片段放在代理配置文件中。见[入站通用字段](README.md)。

```yaml
inbounds:
  edge:  # “edge”为可自定义的入站名
    protocol: vless
    listen: "127.0.0.1:10443"
    user_set: edge_users  # 引用下方同名用户集合
    transport: { type: raw }
    security:
      type: tls
      certificate_file: "./certs/edge.crt"
      private_key: { file: "./certs/edge.key" }
    multiplex:
      enabled: true

user_sets:
  edge_users:  # “edge_users”为可自定义的用户集合名
    alice:  # “alice”为可自定义的用户名
      uuid: "4b39503a-89ba-4e56-912b-99a97345983a"
```

| 字段 | 说明 |
| --- | --- |
| `user_set` | 必填。引用本地用户集合。 |
| `decryption` | 可选。VLESS Encryption 配置字符串。省略或填 `none` 时关闭。 |
| `uuid` | 每个用户必填。填写 UUID 。 |
| `flow` | 用户可选字段。填写 `xtls-rprx-vision` 时，TCP 客户端须填写相同值。可以启用 `decryption`，也可以用 [RAW](../transports/raw.md) 搭配 [TLS 1.3](../security/tls.md) 或 [REALITY](../security/reality.md)。 |
| `transport` | 示例使用 [RAW](../transports/raw.md)，其他写法见 [VLESS 传输组合](../transports/README.md#vless-组合)。 |
| `security` | 示例使用 [TLS 入站](../security/tls.md#入站)，也可按传输组合选择 [REALITY](../security/reality.md#入站)。 |
| `multiplex` | 可选。普通 VLESS 入站可接受 [sing-mux](../multiplex.md#服务端)。 |

UDP 请求可以使用原生数据报或 XUDP。两种方式都使用入站的用户认证和路由配置。

带 Global ID 的 XUDP 会话在承载断开后最多保留 30 秒，受空闲超时限制。已认证用户、来源 IP、目标和所选出站都相同时，新承载可以复用原来的 UDP 源端口。

VLESS Encryption 支持 `native`、`xorpub`、`random`，认证密钥可选 X25519、ML-KEM-768 或两者的组合。可用 Xray 的 `vlessenc` 生成参数。服务端填 `0s` 时只允许 1-RTT，填写带秒单位的正数或范围时允许客户端复用票据。生成的服务端配置字符串填入 `decryption`。

填写 `udp_over_tcp: true` 可启用 [UDP over TCP](../udp-over-tcp.md)。使用 Vision 的用户继续通过 XUDP 转发 UDP。
