# 出站通用字段

在代理配置文件的 `outbounds` 下为每个出站取一个名称。[路由](../routing.md)和 [DNS 的 `via`](../dns.md#上游地址)使用这个名称选定出口。

```yaml
outbounds:
  proxy:  # “proxy”为可自定义的出站名
    protocol: vless
    server: "proxy.example.net"
    port: 443
    uuid: "4b39503a-89ba-4e56-912b-99a97345983a"
    transport: { type: raw }  # TCP 传输
    security:
      type: tls
      server_name: "proxy.example.net"
    multiplex:
      enabled: false  # 对端支持 sing-mux 时设为 true
      protocol: h2mux

  direct:  # 键名“direct”可自定义，协议值 direct 表示直连
    protocol: direct

routing:
  default_outbound: proxy  # 引用上面定义的出站名
```

| 字段 | 说明 |
| --- | --- |
| `protocol` | 必填。选择下方[支持的协议](#协议)，协议页列出专属字段。 |
| `server` | 远端代理必填，填写域名或 IP。 |
| `port` | 远端代理必填，填写整数端口。 |
| `transport` | 可选。选择[传输方式](../transports/README.md)，默认 RAW (TCP)。使用内建传输的协议沿用其协议页说明。 |
| `security` | 可选。示例使用 [TLS 出站](../security/tls.md#出站)，可用类型见[安全设置](../security/README.md)。 |
| `multiplex` | 可选。为普通 VLESS 或 VMess 出站开启 [sing-mux](../multiplex.md#客户端)。 |
| `routing.default_outbound` | 填写默认的出站名，见[路由](../routing.md)。 |

出站名称在同一份配置中须唯一。改名时，更新 `routing.default_outbound`、路由规则的 `outbound` 和 DNS 上游的 `via` 中的相关引用。

## 协议

- [直连](direct.md)
- [拒绝](reject.md)
- [VLESS](vless.md)
- [VMess](vmess.md)
- [Trojan](trojan.md)
- [SOCKS5](socks5.md)
- [AnyTLS](anytls.md)
- [Mieru](mieru.md)
- [Shadowsocks](shadowsocks.md)
- [Hysteria2](hysteria2.md)
- [TUIC](tuic.md)
