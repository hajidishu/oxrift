# MASQUE 入站

MASQUE 使用 [CONNECT-IP](https://www.rfc-editor.org/rfc/rfc9484.html) 在 HTTP 隧道中承载 IPv4 和 IPv6 的 TCP、UDP。客户端通过 HTTP Basic 认证，随后由入站分配隧道地址。

```yaml
inbounds:
  masque_edge:  # “masque_edge”为可自定义的入站名
    protocol: masque
    listen: "0.0.0.0:443"
    security:
      type: tls
      certificate_file: "./certs/fullchain.pem"
      private_key: { file: "./certs/privkey.pem" }
      alpn: [h2, h3]
    masque:
      username: "alice"
      password: "replace-with-your-masque-password"
      path: "/.well-known/masque/ip/{target}/{ipproto}/"
```

| 字段 | 说明 |
| --- | --- |
| `protocol` | 填 `masque`。 |
| `listen` | 必填，节点监听地址和端口，使用 ALPN 选择 TCP 或 UDP。 |
| `security` | 必填。使用 [TLS](../security/tls.md) 提供证书和私钥。 |
| `security.alpn` | `h2` 使用 TCP，`h3` 使用 UDP。两者都填时监听同一个端口号。省略时只启用 `h3`。按需放行这两种流量。 |
| `masque.username`、`masque.password` | 必填。客户端使用同一组 HTTP Basic 凭据。用户名不能含有 `:`。 |
| `masque.path` | 可选。默认 `/.well-known/masque/ip/{target}/{ipproto}/`，变量展开为 `*`。客户端和服务端使用同一个路径。 |

隧道 MTU 为 1280。入站将每条 TCP 连接和 UDP 会话交给[路由](../routing.md)，源 IP 取客户端在隧道内的地址。各客户端独立转发，隧道之间无法直连。本配置用于手动创建入站。
