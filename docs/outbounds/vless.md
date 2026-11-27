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
| `flow` | 可选。服务端用户启用 Vision 时填写 `xtls-rprx-vision`，搭配 [RAW](../transports/raw.md) 与 TLS 或 REALITY。 |

`server` 和 `port` 见[出站通用字段](README.md)。`transport` 和 `security` 分别填写服务端采用的[传输](../transports/README.md#vless-组合)与[安全方式](../security/README.md)。
