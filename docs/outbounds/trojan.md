# Trojan 出站

```yaml
outbounds:
  trojan_edge:  # “trojan_edge”为可自定义的出站名
    protocol: trojan
    server: "proxy.example.net"
    port: 443
    password: "replace-with-the-server-password"
    transport: { type: raw }
    security:
      type: tls
      server_name: "proxy.example.net"
```

`server`、`port` 和 `password` 必填。密码可以直接填写，也可通过 `env` 或 `file` 引用。传输和安全设置需要和服务端一致。

| 字段 | 配置文档 |
| --- | --- |
| `transport` | 示例使用 [RAW](../transports/raw.md)，可用类型见[传输配置](../transports/README.md)。 |
| `security` | 示例使用 [TLS 出站](../security/tls.md#出站)，可用类型见[安全设置](../security/README.md)。 |

支持 TCP 和 UDP。
