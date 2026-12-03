# MASQUE 出站

在代理配置文件的 `outbounds` 下配置。每个出站共用一条 [CONNECT-IP](https://www.rfc-editor.org/rfc/rfc9484.html) 隧道来转发 TCP 和 UDP。服务端需通过隧道分配 IPv4 或 IPv6 地址。

```yaml
outbounds:
  masque_node:  # “masque_node”为可自定义的出站键
    protocol: masque
    server: "proxy.example.net"
    port: 443
    security:
      type: tls
      server_name: "proxy.example.net"
      alpn: [h3]
    masque:
      username: "alice"
      password: "replace-with-your-masque-password"
      remote_nameserver: ["1.1.1.1", "2606:4700:4700::1111"]
      # path: "/.well-known/masque/ip/{target}/{ipproto}/"
      # host: "proxy.example.net"
      # headers:
      #   X-Proxy-Label: "edge"  # HTTP 请求头键名按服务端要求填写
```

| 字段 | 说明 |
| --- | --- |
| `security` | 必填。使用 [TLS](../security/tls.md) 校验服务端证书。 |
| `security.alpn` | 默认使用 HTTP/3。填 `[h2]` 时使用 HTTP/2。 |
| `masque.username`、`masque.password` | 可选，HTTP Basic 凭据。需要认证时一起填写，用户名不能含有 `:`。 |
| `masque.host` | 可选。请求的 HTTP 主机名，可附带端口。默认用 TLS 服务器名或 `server`，非 443 端口会附在主机名后。 |
| `masque.path` | 可选。默认 `/.well-known/masque/ip/{target}/{ipproto}/`，变量展开为 `*`。自定义时填服务端使用的路径。 |
| `masque.headers` | 可选。附加 HTTP 请求头。键填写实际头名。使用自定义 `Authorization` 时省略用户名和密码。 |
| `masque.remote_nameserver` | 可选。填隧道内使用的 DNS 服务器 IP，最多八个。默认值如上例。填 `[]` 时，改用本机的系统解析器。 |

隧道 MTU 为 1280，UDP 负载上限是 IPv4 的 1252 字节和 IPv6 的 1232 字节。Cloudflare WARP 的设备认证、HTTP/1.1 和 CONNECT-UDP 暂未实现。
