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
| `host` | 可选。入站填写后校验 HTTP 主机名。出站省略时使用 TLS／REALITY 服务器名称或远程地址。 |
| `headers` | 出站附加的 HTTP 请求头，默认空。 |
| `padding_bytes` | 请求和响应填充长度的下限与上限，默认 `[100, 1000]`。两端需使用兼容的范围。 |
| `max_post_bytes` | `packet-up` 单个上传请求的字节上限，默认 `1000000`。出站每次最多发送 256 KiB，入站按配置限制接收。 |

## HTTP 版本

| 值 | 底层传输 | 外层安全设置 |
| --- | --- | --- |
| `h1` | HTTP/1.1，使用 TCP | [TLS](../security/tls.md) 或省略 |
| `h2` | HTTP/2，使用 TCP | TLS、[REALITY](../security/reality.md)，或省略以使用 h2c |
| `h3` | HTTP/3，使用 QUIC 和 UDP | TLS |

用于 TLS 的 ALPN 随 HTTP 版本选择。使用 `h3` 时，服务端需要监听对应的 UDP 端口。出站设置 `security.fingerprint: chrome` 或 `firefox` 可使用对应的 [QUIC TLS 指纹](../security/tls.md)。

## 上下行方式

| 值 | 行为 |
| --- | --- |
| `packet-up` | 上行分成多个请求，下行使用独立的流。 |
| `stream-up` | 上行和下行分别使用独立的流。 |
| `stream-one` | 在同一次请求及其响应中完成双向传输。 |
| `auto` | 入站接受三种模式。出站搭配 REALITY 时使用 `stream-one`，其他情况使用 `packet-up`。 |

显式设置 `stream-up` 的入站也接受 `stream-one`。连接 Xray 的 HTTP/1.1 入站时，出站使用 `packet-up` 或 `auto`。需要流式上行时可改用 HTTP/2 或 HTTP/3。

当前支持默认的会话和序号路径、POST 正文上传及 Referer 填充。可指定的下行地址和高级 XMUX 选项暂未开放。

模式说明见 [XHTTP 上游文档](https://github.com/XTLS/Xray-core/discussions/4113)。
