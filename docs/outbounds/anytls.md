# AnyTLS 出站

```yaml
outbounds:
  office:  # “office”为可自定义的出站名
    protocol: anytls
    server: "proxy.example.net"
    port: 443
    password:
      env: ANYTLS_PASSWORD
    security:
      type: tls
      server_name: "proxy.example.net"
```

| 字段 | 说明 |
| --- | --- |
| `server` | 必填。服务端地址。 |
| `port` | 必填。服务端 TCP 端口。 |
| `password` | 必填。填写服务端分配的密码字符串，或通过 `env`、`file` 引用密码。 |
| `security` | 必填。设置为 [TLS](../security/tls.md)。私有 CA 可通过 `security.ca_file` 配置。 |

AnyTLS 会优先复用最近建立的空闲会话，空闲会话默认在 30 秒后关闭。UDP 使用 UDP over TCP v2。
