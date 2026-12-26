# VLESS 出站

```yaml
outbounds:
  office:  # “office”为可自定义的出站名
    protocol: vless
    # wrapper:  # 可选，仅用于 RAW TCP，需替换下方 ws 传输
    #   type: shadowtls
    #   password: "replace-with-shadowtls-password"
    #   server_name: "www.example.com"
    server: "proxy.example.net"
    port: 443
    uuid: "4b39503a-89ba-4e56-912b-99a97345983a"
    transport:
      type: ws
      path: "/proxy"
    security:
      type: tls
      server_name: "proxy.example.net"
    encryption: none  # 可替换为配对的 VLESS Encryption 参数
    packet_encoding: native
    # flow: xtls-rprx-vision  # 需改用 RAW + TLS/REALITY 或配置 encryption，启用时使用 xudp
    # udp_over_tcp: { version: 2 }  # 启用时省略 flow 和 packet_encoding
    multiplex:
      enabled: false  # 对端支持 sing-mux 时设为 true
      protocol: h2mux
      max_connections: 2
      max_streams_per_connection: 8
      idle_timeout: "30s"
      padding: false
```

| 字段 | 说明 |
| --- | --- |
| `wrapper` | 可选。[ShadowTLS v3](../wrappers/shadowtls.md#出站) 仅支持 RAW TCP，不能搭配 REALITY。 搭配 Vision 时需启用 VLESS Encryption。 |
| `uuid` | 必填。填写服务端分配的 UUID 。 |
| `encryption` | 可选。填写与服务端配对的 VLESS Encryption 配置字符串。省略或填 `none` 时关闭。 |
| `flow` | 可选。服务端用户启用 Vision 时填写 `xtls-rprx-vision`。可以启用 `encryption`，也可以用 [RAW](../transports/raw.md) 搭配 TLS 1.3 或 REALITY。 |
| `packet_encoding` | 可选。普通 VLESS 默认 `native`，按原生 VLESS UDP 格式发送。Vision 默认使用 `xudp`。也可为支持 XUDP 的普通 VLESS 出站显式设置 `xudp`。 |
| `transport` | 示例使用 [WebSocket](../transports/websocket.md)，其他写法见 [VLESS 传输组合](../transports/README.md#vless-组合)。 |
| `security` | 示例使用 [TLS 出站](../security/tls.md#出站)，可用类型见[安全设置](../security/README.md)。 |
| `udp_over_tcp` | 可选，见 [UDP over TCP](#udp-over-tcp)。 |
| `multiplex` | 可选，普通 VLESS 可开启[多路复用](#多路复用)。 |

启用 VLESS Encryption 时，模式和认证公钥按服务端配置填写。`1rtt` 每次执行完整握手，`0rtt` 在收到可用票据后尝试复用。

Vision 直传的目标流量继续使用自身的 TLS。配置了 `encryption` 时，直传跳过这一层，外层传输和安全设置继续生效。`random` 模式仍对记录头做掩码。

Vision 出站的 UDP/443 由路由规则决定。

同一个 SOCKS5 UDP 关联访问同一个目标时，XUDP 重连沿用 Global ID。

`server` 和 `port` 见[出站通用字段](README.md)。传输和安全设置按服务端配置填写。

## UDP over TCP

默认关闭。填 `udp_over_tcp: true` 使用 v2，连接要求 v1 的节点时填 `udp_over_tcp: { version: 1 }`。服务端也要支持所选版本。v2 为每个目标创建一条 UDP 流，目标地址在流开头发送一次。

普通 VLESS 出站使用 UoT 时，省略 `flow` 和 `packet_encoding`。

## 多路复用

启用 `multiplex.enabled` 后，多条 TCP 应用连接共用到代理节点的连接。对端需要支持所选 sing-mux 模式。

| 字段 | 说明 |
| --- | --- |
| `multiplex.enabled` | 默认 `false`。 |
| `multiplex.protocol` | `h2mux`（默认）、`smux` v1 或 `yamux`。 |
| `multiplex.max_connections` | 此出站允许的承载连接数，默认 2，范围 1–64。 |
| `multiplex.max_streams_per_connection` | 每条承载的活跃子流上限，默认 8，范围 1–128，需在服务端限制以内。 |
| `multiplex.idle_timeout` | 空闲承载保留时间，默认 `"30s"`。 |
| `multiplex.padding` | 是否使用 sing-mux 填充，默认 `false`。 |

Vision 使用自身的 TCP 转发流程。开启 Vision 时关闭 sing-mux 和 UoT，并将 `packet_encoding` 设为 `xudp` 或省略。
