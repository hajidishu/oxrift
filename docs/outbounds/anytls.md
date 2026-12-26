# AnyTLS 出站

```yaml
outbounds:
  office:  # “office”为可自定义的出站名
    protocol: anytls
    # wrapper:  # 可选，仅用于 RAW TCP
    #   type: shadowtls
    #   password: "replace-with-shadowtls-password"
    #   server_name: "www.example.com"
    server: "proxy.example.net"
    port: 443
    password: "replace-with-a-long-password"
    security:
      type: tls
      server_name: "proxy.example.net"
```

| 字段 | 说明 |
| --- | --- |
| `wrapper` | 可选。[ShadowTLS v3](../wrappers/shadowtls.md#出站) 仅支持 RAW TCP，不能搭配 REALITY。 |
| `server` | 必填。服务端地址。 |
| `port` | 必填。服务端 TCP 端口。 |
| `password` | 必填。填写服务端分配的密码。 |
| `security` | 通常填写 [TLS](../security/tls.md#出站) 或 [REALITY](../security/reality.md#出站)。仅当对端只用 ShadowTLS 时可省略，此时代理凭据和数据缺少传输加密。 |

使用 REALITY 时，将示例中的整个 `security` 块替换为 [REALITY 出站配置](../security/reality.md#出站)，填写与服务端对应的公钥、服务器名称和短 ID。

AnyTLS 会优先复用最近建立的空闲会话，空闲会话默认在 30 秒后关闭。UDP 使用 UDP over TCP v2。
