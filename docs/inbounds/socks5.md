# SOCKS5 入站

把下面的内容写在 [代理配置文件](../configuration-example.md#configyaml) 中。

```yaml
inbounds:
  local:  # “local”为可自定义的入站名
    protocol: socks5
    listen: "127.0.0.1:1080"

outbounds:
  direct:  # 键名“direct”可自定义，协议值 direct 表示直连
    protocol: direct

routing:
  default_outbound: direct
```

`protocol` 填写 `socks5`。本地客户端把 SOCKS5 代理地址设置为 `127.0.0.1:1080`。该示例使用回环监听和无认证模式。

其他监听字段见[入站通用字段](README.md)。使用远程代理时，在同一份配置中定义[出站](../outbounds/README.md)，再用[路由](../routing.md)指定去向。

填写 `udp_over_tcp: true` 可启用 [UDP over TCP](../udp-over-tcp.md)。
