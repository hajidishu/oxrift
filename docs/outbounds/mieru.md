# Mieru 出站

```yaml
outbounds:
  edge:  # “edge”为可自定义的出站名
    protocol: mieru
    server: "proxy.example.net"
    port: 2012
    username: alice
    password: "replace-with-a-long-password"
    mieru:
      network: tcp
      # mtu: 1400  # 改用 network: udp 后可调整
```

| 字段 | 说明 |
| --- | --- |
| `server`、`port` | 必填。服务端地址和端口。 |
| `username`、`password` | 必填。填写服务端分配的用户名和密码。 |
| `mieru.network` | `tcp`（默认）或 `udp`，与服务端一致。 |
| `mieru.mtu` | UDP 模式下的 MTU，默认 `1400`，范围 `1280–1500`。 |

两种网络都可代理 TCP 和 UDP。出站使用标准握手。
