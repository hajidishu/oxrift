# XHTTP

XHTTP 的 HTTP 版本和上下行方式都写在同一个 `transport` 小节。

```yaml
transport:
  type: xhttp
  http_version: h2
  mode: stream-up
  path: "/proxy"
  host: "proxy.example.net"
```

| 字段 | 说明 |
| --- | --- |
| `type` | 填写 `xhttp`。 |
| `http_version` | 必填。填写 `h1`、`h2` 或 `h3`。 |
| `mode` | 默认 `auto`。也可指定 `packet-up`、`stream-up` 或 `stream-one`。 |
| `path` | 请求路径，默认 `"/"`。上下行端点使用相同的路径。 |
| `host` | 可选。出站的 HTTP 主机名。 |

## HTTP 版本

| 值 | 底层传输 | 外层安全设置 |
| --- | --- | --- |
| `h1` | HTTP/1.1，使用 TCP | [TLS](../security/tls.md) 或省略 |
| `h2` | HTTP/2，使用 TCP | TLS 或 [REALITY](../security/reality.md) |
| `h3` | HTTP/3，使用 QUIC 和 UDP | TLS |

用于 TLS 的 ALPN 随 HTTP 版本选择。使用 `h3` 时，服务端需要监听对应的 UDP 端口。

## 上下行方式

| 值 | 行为 |
| --- | --- |
| `packet-up` | 上行分成多个请求，下行使用独立的流。 |
| `stream-up` | 上行和下行分别使用独立的流。 |
| `stream-one` | 在同一次请求及其响应中完成双向传输。 |
| `auto` | 入站接受可用模式，出站根据 HTTP 版本和安全方式选择。希望固定行为时，两端指定同一种模式。 |

模式说明见 [XHTTP 上游文档](https://github.com/XTLS/Xray-core/discussions/4113)。
