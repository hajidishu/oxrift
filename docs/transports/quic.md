# QUIC 传输

```yaml
transport:
  type: quic
security:
  type: tls
  server_name: "proxy.example.net"
```

在客户端和服务端都设置 `transport.type: quic`。服务端填写证书和私钥，客户端按 [TLS](../security/tls.md) 验证服务端证书，也可选择[浏览器模板或带 ALPN 的随机指纹](../security/tls.md#出站指纹)。ALPN 默认为 `h3`，双方自定义时应填相同的值。

QUIC 监听 UDP 端口。每个代理连接使用一条可靠的双向 QUIC 流，同一出站的多个流复用 QUIC 连接。

可搭配 VLESS、VMess、Trojan。与 sing-box 配置对接时使用 V2Ray 传输 `type: quic`。Xray 从 v24.9.7 移除了这类 QUIC 传输。
