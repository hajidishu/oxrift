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
| `certificate_file` | 必填。PEM 证书链文件路径。 |
| `private_key` | 必填。证书私钥的 `file` 或 `env` 引用。 |
| `alpn` | 可选。允许协商的协议列表。省略时按选定传输使用默认值。 |

## 出站

```yaml
security:
  type: tls
  server_name: "proxy.example.net"
```

| 字段 | 说明 |
| --- | --- |
| `server_name` | 可选。用于服务器身份校验和 SNI 的域名。省略时按出站 `server` 校验证书身份。 |
| `ca_file` | 可选。用于信任私有证书颁发机构的 PEM 文件。 |
| `alpn` | 可选。客户端提供的协议列表。值需与传输及服务端协商设置一致。 |

出站验证证书链和服务器身份。WebSocket 和 HTTPUpgrade 使用 `http/1.1`，HTTP/2 和 gRPC 使用 `h2`。XHTTP 按[所选 HTTP 版本](../transports/xhttp.md#http-版本)配置。
