# 安全设置

`security` 选择连接的外层安全方式，放在入站或出站条目中。TLS、REALITY 和 ShadowTLS 通过 `security.type` 选择。代理协议自带的认证与加密字段见相应协议页。

下例为出站的 TLS 设置。入站的证书和私钥写法见各类型文档。

```yaml
security:
  type: tls
  server_name: "proxy.example.net"
```

| `security.type` | 配置文档 |
| --- | --- |
| `tls` | [TLS](tls.md) |
| `reality` | [REALITY](reality.md) |
| `shadowtls` | [ShadowTLS v3](shadowtls.md) |

省略 `security` 表示没有额外的外层安全设置。是否允许省略，以及可与哪种传输搭配，见[传输配置](../transports/README.md)和对应协议页。
