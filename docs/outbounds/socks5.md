# SOCKS5 出站

```yaml
outbounds:
  upstream:  # “upstream”为可自定义的出站名
    protocol: socks5
    server: "127.0.0.1"
    port: 1080
    username: alice
    password: "replace-with-your-socks5-password"
```

| 字段 | 说明 |
| --- | --- |
| `server` | 必填。上游 SOCKS5 服务器地址。 |
| `port` | 必填。上游 SOCKS5 服务器端口。 |
| `username`、`password` | 可选。使用认证时填写上游服务器的用户名和密码。 |

TCP 通过 SOCKS5 CONNECT 转发。UDP 需要上游支持 UDP ASSOCIATE，同时保持 TCP 控制连接。
