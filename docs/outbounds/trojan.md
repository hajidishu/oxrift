# Trojan 出站

```yaml
outbounds:
  trojan_edge:  # “trojan_edge”为可自定义的出站名
    protocol: trojan
    server: "proxy.example.net"
    port: 443
    password: "replace-with-the-server-password"
    security:
      type: tls
      server_name: "proxy.example.net"
```

`server`、`port` 和 `password` 必填。密码可以直接填写，也可通过 `env` 或 `file` 引用。传输和安全设置需要和服务端一致，见[传输](../transports/README.md)和 [TLS](../security/tls.md)。

支持 TCP 和 UDP。
