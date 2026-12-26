# Trojan 出站

```yaml
outbounds:
  trojan_edge:  # “trojan_edge”为可自定义的出站名
    protocol: trojan
    # wrapper:  # 可选，仅用于 RAW TCP
    #   type: shadowtls
    #   password: "replace-with-shadowtls-password"
    #   server_name: "www.example.com"
    server: "proxy.example.net"
    port: 443
    password: "replace-with-the-server-password"
    transport: { type: raw }
    security:
      type: tls
      server_name: "proxy.example.net"
```

`server`、`port` 和 `password` 必填。填写服务端分配的密码。传输和安全设置需要和服务端一致。

| 字段 | 配置文档 |
| --- | --- |
| `wrapper` | 可选。[ShadowTLS v3](../wrappers/shadowtls.md#出站) 仅支持 RAW TCP，不能搭配 REALITY。 |
| `transport` | 示例使用 [RAW](../transports/raw.md)，可用类型见[传输配置](../transports/README.md)。 |
| `security` | 通常填写 [TLS](../security/tls.md#出站) 或 [REALITY](../security/reality.md#出站)。仅当对端只用 ShadowTLS 时可省略，此时代理凭据和数据缺少传输加密。 |

支持 TCP 和 UDP。
