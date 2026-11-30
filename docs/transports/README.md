# 传输配置

`transport` 定义代理协议在网络上的传输方式。`protocol`、`transport.type` 和 `security.type` 各自选择，三者需要组成有效配置。省略 `transport` 时，通用传输默认使用 RAW。

下面的 `transport` 放在入站或出站条目下。示例使用 WebSocket。

```yaml
transport:
  type: ws
  path: "/proxy"
```

| `transport.type` | 配置文档 |
| --- | --- |
| `raw` | [RAW (TCP)](raw.md) |
| `ws` | [WebSocket](websocket.md) |
| `httpupgrade` | [HTTPUpgrade](httpupgrade.md) |
| `h2` | [HTTP/2](h2.md) |
| `grpc` | [gRPC](grpc.md) |
| `quic` | [QUIC](quic.md) |
| `xhttp` | [XHTTP](xhttp.md) |
| `mkcp` | [mKCP](mkcp.md) |

## VLESS 组合

| 传输 | 可搭配的外层安全设置 |
| --- | --- |
| RAW (TCP) | [TLS](../security/tls.md)、[REALITY](../security/reality.md)，或省略 |
| WebSocket | TLS，或省略 |
| HTTPUpgrade | TLS，或省略 |
| HTTP/2 | TLS |
| gRPC | TLS、REALITY，或省略 |
| QUIC | TLS |
| XHTTP | 按 HTTP 版本选择，见 [XHTTP](xhttp.md#http-版本) |
| mKCP | TLS，或省略 |

VLESS Vision 可以使用 VLESS Encryption，或使用 RAW 搭配 TLS 1.3 或 REALITY。AnyTLS 使用内置的 TCP 会话层。Shadowsocks 使用自己的传输，参见对应的[入站协议](../inbounds/README.md#协议)或[出站协议](../outbounds/README.md#协议)。
