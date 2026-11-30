# Mieru 出站

```yaml
outbounds:
  edge:  # “edge”为可自定义的出站名
    protocol: mieru
    server: "proxy.example.net"
    port: 2012
    username: alice
    password: { env: MIERU_PASSWORD }
    mieru:
      network: tcp
```

| 字段 | 说明 |
| --- | --- |
| `server`、`port` | 必填。服务端地址和端口。 |
| `username`、`password` | 必填。密码可直接填写，也可使用 `env` 或 `file` 引用。 |
| `mieru.network` | `tcp`（默认）或 `udp`，与服务端一致。 |
| `mieru.mtu` | UDP 模式下的 MTU，默认 `1400`，范围 `1280–1500`。 |

两种网络都可代理 TCP 和 UDP。出站使用标准握手。
