# TLS

TLS 配置放在入站或出站的 `security` 下，`type` 填写 `tls`。

## 入站

```yaml
security:
  type: tls
  certificate_file: "./certs/edge.crt"
  private_key:
    file: "./certs/edge.key"
```

| 字段 | 说明 |
| --- | --- |
| `certificate_file` | 使用本机证书时必填。PEM 证书链文件路径。 |
| `private_key` | 使用本机证书时必填。`file` 填写 PEM 私钥文件路径。 |
| `acme` | 可选。自动签发和续期，与证书文件配置二选一。见 [ACME 自动证书](acme.md)。 |
| `alpn` | 可选。允许协商的协议列表。省略时按选定传输使用默认值。 |

## 出站

```yaml
security:
  type: tls
  server_name: "proxy.example.net"
  fingerprint: chrome
```

| 字段 | 说明 |
| --- | --- |
| `server_name` | 可选。用于服务器身份校验和 SNI 的域名。省略时按出站 `server` 校验证书身份。 |
| `ca_file` | 可选。用于信任私有证书颁发机构的 PEM 文件。 |
| `pinned_peer_cert_sha256` | 可选。固定服务端叶证书的 SHA-256，可填 64 位十六进制或 OpenSSL 的冒号分隔形式。和 `ca_file` 二选一。 |
| `alpn` | 可选。客户端提供的协议列表。值需与传输及服务端协商设置一致。 |
| `fingerprint` | 可选。默认 `rustls`。支持浏览器模板和[随机指纹](#出站指纹)。 |

出站默认验证证书链和服务器身份。WebSocket 和 HTTPUpgrade 使用 `http/1.1`，HTTP/2 和 gRPC 使用 `h2`。XHTTP 按[所选 HTTP 版本](../transports/xhttp.md#http-版本)配置。

连接自签节点时，可以把可信来源提供的证书指纹写入 `pinned_peer_cert_sha256`。启用后，出站以叶证书指纹匹配和 TLS 握手签名为依据建立信任，`server_name` 仍用于 SNI。节点更换证书时需更新指纹。

```yaml
security:
  type: tls
  server_name: "proxy.example.net"
  pinned_peer_cert_sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"  # 替换为节点的证书 SHA-256
```

## 出站指纹

在出站的 `security` 中填写 `fingerprint`，例如 `fingerprint: randomized`。

| 值 | 行为 |
| --- | --- |
| `rustls` | 默认值，使用原生 TLS 握手。 |
| `chrome`、`firefox` | 选择对应的浏览器模板。 |
| `random` | 进程首次使用时从 Chrome 和 Firefox 中选一个。 |
| `randomized`、`randomizedalpn` | 两种写法等价。随机排列可用的加密套件和扩展，保留传输所需的 ALPN。 |
| `randomizednoalpn` | 使用独立的随机握手配置，不发送 ALPN。不要同时填写 `alpn`。 |

随机选择在同一进程内保持稳定，重启后重新选择。每条连接仍会生成新的握手随机数和临时密钥。

`randomizednoalpn` 可用于 RAW、mKCP、WebSocket、HTTPUpgrade 和 XHTTP H1。使用 HTTP/1.1 时，服务端须接受未协商 ALPN 的连接。HTTP/2、gRPC、QUIC、XHTTP H2/H3、NaïveProxy 和 MASQUE 需要 ALPN。

流式 TLS 和 QUIC 的 `chrome` 指纹均参考 Chrome 158，分别使用 TCP 和 HTTP/3 的 ClientHello。Chrome 会按本地信任库发送已知的根证书标识（Trust Anchor IDs），使用 `pinned_peer_cert_sha256` 时省略。REALITY 使用独立的身份验证，也不发送这些标识。

`firefox` 参考 Firefox 148。浏览器指纹只调整 TLS 握手。QUIC 传输参数由 Quinn 生成，HTTP/3 帧由 Oxrift 处理。Hysteria2 和 TUIC 使用各自的原生 QUIC 握手。

NaïveProxy 出站使用 `chrome` 时，H2 可回退到 HTTP/1.1，H3 使用 NaïveProxy 的 QUIC 会话参数。

使用浏览器模板或 `randomized` 时，RAW 和 mKCP 出站默认提供 `h2` 和 `http/1.1`，可用 `alpn` 自定义。QUIC 和 XHTTP 的 HTTP/3 模式使用各自的握手配置。

`firefox` 在流式 TLS 1.3 中支持会话恢复。首次连接会声明支持 PSK-DHE，收到服务端签发的会话票据后，同一出站的后续连接可尝试恢复。没有可用票据或服务端拒绝恢复时，仍可完整握手。Firefox 的 TLS 1.2 连接仅允许通过会话 ID 恢复。REALITY 每次连接都执行完整握手。
