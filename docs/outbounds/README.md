# 出站通用字段

在代理配置文件的 `outbounds` 下为每个出站填写一个自定义键。[路由](../routing.md)和 [DNS 的 `via`](../dns.md#上游地址)用这个键选定出口。

```yaml
outbounds:
  proxy:  # “proxy”为可自定义的出站键
    name: "香港 01 🇭🇰"  # 可选，图形客户端显示名称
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
  default_outbound: proxy  # 引用上面的出站键 proxy
```

| 字段 | 说明 |
| --- | --- |
| `name` | 可选。供图形客户端显示，可填中文、空格和 emoji。省略或留空时，界面使用出站键作为显示名。 |
| `protocol` | 必填。选择下方[支持的协议](#协议)，协议页列出专属字段。 |
| `server` | 远端代理必填，填写域名或 IP。 |
| `port` | 远端代理必填，填写整数端口。 |
| `transport` | 可选。选择[传输方式](../transports/README.md)，默认 RAW (TCP)。使用内建传输的协议沿用其协议页说明。 |
| `security` | 可选。示例使用 [TLS 出站](../security/tls.md#出站)，可用类型见[安全设置](../security/README.md)。 |
| `multiplex` | 可选。为普通 [VLESS](vless.md#多路复用) 或 [VMess](vmess.md#多路复用) 出站开启 sing-mux。 |
| `udp_over_tcp` | 可选。见 [SOCKS5](socks5.md#udp-over-tcp)、[VLESS](vless.md#udp-over-tcp)、[VMess](vmess.md#udp-over-tcp)、[Shadowsocks](shadowsocks.md#udp-over-tcp) 或 [NaïveProxy](naive.md#udp-over-tcp)。 |
| `routing.default_outbound` | 填写默认出站的键，见[路由](../routing.md)。 |

UoT 通过可靠流传递 UDP，底层丢包重传可能增加后续报文的延迟。

多个出站可以使用相同的显示名。同一份配置中的出站键须唯一。修改出站键时，同步更新 `routing.default_outbound`、路由规则的 `outbound` 和 DNS 上游的 `via` 中的相关引用。

## 协议

- [直连](direct.md)
- [拒绝](reject.md)
- [VLESS](vless.md)
- [VMess](vmess.md)
- [Trojan](trojan.md)
- [HTTP](http.md)
- [SOCKS5](socks5.md)
- [AnyTLS](anytls.md)
- [Mieru](mieru.md)
- [Shadowsocks](shadowsocks.md)
- [Hysteria2](hysteria2.md)
- [TUIC](tuic.md)
- [Snell](snell.md)
- [MASQUE](masque.md)
- [NaïveProxy](naive.md)
