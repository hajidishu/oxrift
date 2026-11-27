# gRPC

```yaml
transport:
  type: grpc
  service_name: "proxy"
  authority: "proxy.example.net"
```

| 字段 | 说明 |
| --- | --- |
| `type` | 填写 `grpc`。 |
| `service_name` | 必填。客户端和服务端使用相同的服务名。 |
| `authority` | 可选。出站请求的 HTTP/2 `:authority`。 |

gRPC 使用 HTTP/2。选择 [TLS](../security/tls.md) 时使用 `h2` ALPN，也可搭配 [REALITY](../security/reality.md)。
