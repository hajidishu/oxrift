# AnyTLS 出站

```yaml
outbounds:
  office:
    protocol: anytls
    server: "proxy.example.net"
    port: 443
    password:
      env: ANYTLS_PASSWORD
    security:
      type: tls
      server_name: "proxy.example.net"
```

`password` 必填，填写服务端分配的密码或秘密引用。AnyTLS 使用自带的 TCP 会话层。证书校验和服务器名称见 [TLS](../security/tls.md)。其他字段见[出站通用字段](README.md)。
