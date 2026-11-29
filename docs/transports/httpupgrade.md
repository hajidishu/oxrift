# HTTPUpgrade

HTTPUpgrade 在 HTTP/1.1 握手成功后直接传输代理数据。可用于明文 TCP，也可搭配 [TLS](../security/tls.md)。TLS 默认使用 `http/1.1` ALPN。

```yaml
transport:
  type: httpupgrade
  path: /proxy
  host: proxy.example.net
```

| 字段 | 说明 |
| --- | --- |
| `path` | 请求路径，默认 `/`。出站与入站应填写相同路径。 |
| `host` | 可选。入站填写后校验请求的 Host。出站省略时使用 TLS 服务器名称或远程地址。 |
| `headers` | 出站的额外 HTTP 请求头，默认空。 |
| `fast_open` | 出站可在收到 HTTP `101` 前发送代理首包，默认 `false`。与 Xray 对接时建议仅在 TLS 下启用。 |
| `websocket_key` | 出站发送 WebSocket 握手密钥，默认 `false`。仅在反向代理要求该头时启用。sing-box 的 HTTPUpgrade 入站要求省略该头。 |

通过反向代理使用时，反向代理需要转发 HTTP Upgrade。
