# HTTP 出站

HTTP 出站通过 HTTP/1.1 CONNECT 把 TCP 连接交给上游代理。路由选中此出站后，Oxrift 将目标域名或 IP 连同端口交给上游。域名由上游解析。上游需允许 CONNECT 到目标端口，例如访问普通 HTTP 网站时也需允许 CONNECT 到 80 端口。

```yaml
outbounds:
  upstream_http:  # “upstream_http”为可自定义的出站名
    protocol: http
    server: "proxy.example.net"
    port: 3128
    username: "alice"  # 可选。上游要求 Basic 认证时填写
    password: "replace-with-your-proxy-password"
    transport: { type: raw }
    security: { type: none }
    # 上游使用 HTTPS 代理时，用下面的 security 替换上一行，并填写实际端口
    # security:
    #   type: tls
    #   server_name: "proxy.example.net"
```

| 字段 | 说明 |
| --- | --- |
| `protocol` | 填 `http`。 |
| `server`、`port` | 必填，填写上游代理的地址和端口。 |
| `username`、`password` | 可选，上游要求 HTTP Basic 认证时同时填写。用户名不能含冒号。 |
| `transport` | 默认为 [RAW](../transports/raw.md)。 |
| `security` | 默认 `none`。上游使用 HTTPS 时选择 [TLS](../security/tls.md#出站)，ALPN 使用 `http/1.1`。 |

HTTP CONNECT 出站转发 TCP。UDP 流量可在[路由](../routing.md)中分给支持 UDP 的出站。用作 [DNS 的 `via`](../dns.md#上游地址) 时，可承载 TCP、DoT 或 DoH 查询。
