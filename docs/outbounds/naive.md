# NaïveProxy 出站

在代理配置文件的 `outbounds` 下配置。每个出站复用与代理服务器的 HTTP/2 或 HTTP/3 会话，目标 TCP 连接使用独立的 CONNECT 流。

```yaml
outbounds:
  naive_node:  # “naive_node”为可自定义的出站键
    protocol: naive
    server: "proxy.example.net"
    port: 443
    username: "alice"
    password: "alice-proxy-password"
    udp_over_tcp: true  # 可选，服务端也需要支持 UoT
    # udp_over_tcp: { version: 1 }  # 要求 v1 时替换上一行
    security:
      type: tls
      server_name: "proxy.example.net"
      alpn: [h2]
```

| 字段 | 说明 |
| --- | --- |
| `server` | 必填。代理服务器的域名或 IP。 |
| `port` | 可选。默认 `443`。 |
| `username`、`password` | 必填。填服务端分配的凭据，用户名不能含有冒号。 |
| `udp_over_tcp` | 可选。默认关闭。见 [UDP over TCP](#udp-over-tcp)。 |
| `security` | 必填。使用 [TLS](../security/tls.md) 验证代理证书。未填 `server_name` 时从 `server` 取值。 |
| `security.alpn` | 可选。默认 `[h2]`，通过 TCP 连接。填 `[h3]` 时通过 QUIC 连接。H2 搭配 `security.fingerprint: chrome` 时，远端也可选择 HTTP/1.1，每条隧道使用独立的 TLS 连接。 |

每条新的 H2 或 H3 会话先请求代理站点首页，再在建立首条 CONNECT 时并发加载最多四项同源资源。网页请求失败时，出站继续建立隧道。CONNECT 建立时协商 NaïveProxy 填充。出站默认承载 TCP，可开启 UoT 来转发 UDP。选择 H3 时，服务器端口需能接收 UDP。出站会根据对端支持情况使用 QPACK 动态表压缩头字段。

## UDP over TCP

默认关闭。填 `udp_over_tcp: true` 使用 v2，连接要求 v1 的节点时填 `udp_over_tcp: { version: 1 }`。服务端也要支持所选版本。v2 为每个目标创建一条 UDP 流，目标地址在流开头发送一次。

H2 在 TCP 上传输，H3 使用 QUIC 可靠流。
