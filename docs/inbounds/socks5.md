# SOCKS5 入站

把下面的内容写在 [代理配置文件](../configuration.md#configyaml) 中。

```yaml
inbounds:
  local:  # “local”为可自定义的入站名
    protocol: socks5
    listen: "127.0.0.1:1080"
    udp_over_tcp: false
    transport: { type: raw }
    security: { type: none }

outbounds:
  direct:  # 键名“direct”可自定义，协议值 direct 表示直连
    protocol: direct

routing:
  default_outbound: direct
```

| 字段 | 说明 |
| --- | --- |
| `protocol` | 填 `socks5`，本地入站使用无认证模式。 |
| `listen` | 必填，使用回环地址和端口。客户端填写相同地址。 |
| `transport` | 可选，默认 [RAW](../transports/raw.md)。 |
| `security` | 可选，默认 `none`。使用外层安全时见[安全设置](../security/README.md)。 |
| `udp_over_tcp` | 可选，默认关闭。见 [UDP over TCP](#udp-over-tcp)。 |

其他监听字段见[入站通用字段](README.md)。使用远程代理时，在同一份配置中定义[出站](../outbounds/README.md)，再用[路由](../routing.md)指定去向。

## UDP over TCP

`udp_over_tcp: true` 允许客户端用 TCP 承载 UDP 报文，支持 UoT v1、v2 固定目标和 v2 多目标。默认 `false`。同一入站仍接受普通 TCP和原生 UDP，UDP 按每个报文的实际目标选路。
