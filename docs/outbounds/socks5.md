# SOCKS5 出站

```yaml
outbounds:
  upstream:  # “upstream”为可自定义的出站名
    protocol: socks5
    server: "127.0.0.1"
    port: 1080
    username: alice
    password: "replace-with-your-socks5-password"
    udp_over_tcp: false  # 对端支持时可开启
    # udp_over_tcp: { version: 1 }  # 要求 v1 时替换上一行
```

| 字段 | 说明 |
| --- | --- |
| `udp_over_tcp` | 可选，见 [UDP over TCP](#udp-over-tcp)。 |
| `server` | 必填。上游 SOCKS5 服务器地址。 |
| `port` | 必填。上游 SOCKS5 服务器端口。 |
| `username`、`password` | 可选。使用认证时填写上游服务器的用户名和密码。 |

TCP 通过 SOCKS5 CONNECT 转发。默认通过 UDP ASSOCIATE 建立 UDP 中继，同时保持 TCP 控制连接。

## UDP over TCP

默认关闭。填 `udp_over_tcp: true` 使用 v2，连接要求 v1 的节点时填 `udp_over_tcp: { version: 1 }`。服务端也要支持所选版本。v2 为每个目标创建一条 UDP 流，目标地址在流开头发送一次。
