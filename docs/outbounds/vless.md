# VLESS 出站

```yaml
outbounds:
  office:  # “office”为可自定义的出站名
    protocol: vless
    server: "proxy.example.net"
    port: 443
    uuid: "4b39503a-89ba-4e56-912b-99a97345983a"
    transport:
      type: ws
      path: "/proxy"
    security:
      type: tls
      server_name: "proxy.example.net"
    multiplex:
      enabled: false  # 对端支持 sing-mux 时设为 true
      protocol: h2mux
```

| 字段 | 说明 |
| --- | --- |
| `uuid` | 必填。填写服务端分配的 UUID 。 |
| `encryption` | 可选。填写与服务端配对的 VLESS Encryption 配置字符串。省略或填 `none` 时关闭。 |
| `flow` | 可选。服务端用户启用 Vision 时填写 `xtls-rprx-vision`。可以启用 `encryption`，也可以用 [RAW](../transports/raw.md) 搭配 TLS 1.3 或 REALITY。 |
| `packet_encoding` | 可选。普通 VLESS 默认 `native`，按原生 VLESS UDP 格式发送。Vision 默认使用 `xudp`。也可为支持 XUDP 的普通 VLESS 出站显式设置 `xudp`。 |
| `transport` | 示例使用 [WebSocket](../transports/websocket.md)，其他写法见 [VLESS 传输组合](../transports/README.md#vless-组合)。 |
| `security` | 示例使用 [TLS 出站](../security/tls.md#出站)，可用类型见[安全设置](../security/README.md)。 |
| `multiplex` | 可选。对端接受时，为普通 VLESS TCP 开启 [sing-mux](../multiplex.md#客户端)。 |

启用 VLESS Encryption 时，模式和认证公钥按服务端配置填写。`1rtt` 每次执行完整握手，`0rtt` 在收到可用票据后尝试复用。

Vision 直传的目标流量继续使用自身的 TLS。配置了 `encryption` 时，直传跳过这一层，外层传输和安全设置继续生效。`random` 模式仍对记录头做掩码。

Vision 出站的 UDP/443 由路由规则决定。

同一个 SOCKS5 UDP 关联访问同一个目标时，XUDP 重连沿用 Global ID。

`server` 和 `port` 见[出站通用字段](README.md)。传输和安全设置按服务端配置填写。

填写 `udp_over_tcp: true` 可启用 [UDP over TCP](../udp-over-tcp.md)。服务端也需要支持此扩展。该选项适用于普通 VLESS。出站启用时请省略 `flow` 和 `packet_encoding`。
