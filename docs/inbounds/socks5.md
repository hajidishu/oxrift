# SOCKS5 入站

把下面的内容写在 [代理配置文件](../configuration.md#configyaml) 中。

```yaml
inbounds:
  local:  # “local”为可自定义的入站名
    protocol: socks5
    listen: "127.0.0.1:1080"
    user_set: proxy_users  # 可选，引用下方用户集合
    udp_over_tcp: false
    transport: { type: raw }
    security: { type: none }

user_sets:
  proxy_users:  # “proxy_users”为可自定义的用户集合名
    alice:  # “alice”为可自定义的用户名
      password: "replace-with-your-password"
      # speed_limit: "100Mbps"  # 可选，用户速率上限
      # device_limit: 2  # 可选，同时在线的来源 IP 数上限

outbounds:
  direct:  # 键名“direct”可自定义，协议值 direct 表示直连
    protocol: direct

routing:
  default_outbound: direct
```

| 字段 | 说明 |
| --- | --- |
| `protocol` | 填 `socks5`。 |
| `listen` | 必填，填写 IP 和端口。省略 `user_set` 时只允许回环地址。 |
| `user_set` | 可选，引用[用户集合](README.md#用户集合)并启用用户名密码认证。 |
| `password` | 启用认证时每位用户必填。用户名取集合内的键，两项各占 1–255 字节。 |
| `transport` | 可选，默认 [RAW](../transports/raw.md)。 |
| `security` | 可选，默认 `none`。使用外层安全时见[安全设置](../security/README.md)。 |
| `udp_over_tcp` | 可选，默认关闭。见 [UDP over TCP](#udp-over-tcp)。 |

UDP 中继在控制连接认证后建立，并在控制连接关闭时回收。认证凭据在普通 TCP 上以明文传输。

其他监听字段见[入站通用字段](README.md)。使用远程代理时，在同一份配置中定义[出站](../outbounds/README.md)，再用[路由](../routing.md)指定去向。

## UDP over TCP

`udp_over_tcp: true` 允许客户端用 TCP 承载 UDP 报文，支持 UoT v1、v2 固定目标和 v2 多目标。默认 `false`。同一入站仍接受普通 TCP和原生 UDP，UDP 按每个报文的实际目标选路。
