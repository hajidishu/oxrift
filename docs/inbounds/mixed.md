# Mixed 入站

同一个 TCP 端口接受 [HTTP 代理](http.md) 和 [SOCKS5](socks5.md) 连接。[系统代理](../system-proxy.md)也可以选择这个入站。

```yaml
inbounds:
  local:  # 可自定义的入站名
    protocol: mixed
    listen: "127.0.0.1:7890"
    udp_over_tcp: false
    # user_set: accounts  # 开启认证时取消注释

# user_sets:
#   accounts:  # 自定义集合名，对应 user_set
#     alice:  # 自定义用户名
#       password: "replace-with-a-strong-password"
#       speed_limit: "100Mbps"  # 可选
#       device_limit: 2  # 可选
```

| 字段 | 说明 |
| --- | --- |
| `protocol` | 填 `mixed`。仅支持明文 TCP 入站。 |
| `listen` | 必填。监听地址和端口。 |
| `user_set` | 回环地址可省略，其他地址必填。HTTP Basic 和 SOCKS5 共享账号。用户名不能含冒号，用户名和密码均为 1–255 字节且不能含控制字符。 |
| `udp_over_tcp` | 默认关闭。只控制 SOCKS5 的 [UoT](socks5.md#udp-over-tcp)，不影响原生 UDP ASSOCIATE。 |
