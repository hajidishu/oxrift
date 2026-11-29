# VLESS 出站

```yaml
outbounds:
  office:
    protocol: vless
    server: "proxy.example.net"
    port: 443
    uuid:
      env: VLESS_UUID
    transport:
      type: ws
      path: "/proxy"
    security:
      type: tls
      server_name: "proxy.example.net"
```

| 字段 | 说明 |
| --- | --- |
| `uuid` | 必填。填写服务端分配的 UUID 或秘密引用。 |
| `encryption` | 可选。填写与服务端配对的 VLESS Encryption 配置字符串。省略或填 `none` 时关闭。 |
| `flow` | 可选。服务端用户启用 Vision 时填写 `xtls-rprx-vision`，搭配 [RAW](../transports/raw.md) 与 TLS 1.3 或 REALITY。 |
| `packet_encoding` | 可选。普通 VLESS 默认 `native`，按原生 VLESS UDP 格式发送。Vision 默认使用 `xudp`。也可为支持 XUDP 的普通 VLESS 出站显式设置 `xudp`。 |

启用 VLESS Encryption 时，模式和认证公钥按服务端配置填写。`1rtt` 每次执行完整握手，`0rtt` 在收到可用票据后尝试复用。

Vision 出站的 UDP/443 由路由规则决定。

`server` 和 `port` 见[出站通用字段](README.md)。`transport` 和 `security` 分别填写服务端采用的[传输](../transports/README.md#vless-组合)与[安全方式](../security/README.md)。
