# WebSocket

```yaml
transport:
  type: ws
  path: "/proxy"
  host: "proxy.example.net"
```

| 字段 | 说明 |
| --- | --- |
| `type` | 填写 `ws`。 |
| `path` | 握手路径，默认 `"/"`。客户端与服务端填写相同的值。 |
| `host` | 可选。出站使用的 HTTP `Host` 请求头，省略时沿用服务器地址。 |

WebSocket 可搭配 [TLS](../security/tls.md)，使用 HTTP/1.1 握手。
