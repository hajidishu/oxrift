# 出站通用字段

在代理配置文件的 `outbounds` 下为每个出站取一个名称。[路由](../routing.md)和 [DNS 的 `via`](../dns.md#上游地址)使用这个名称选定出口。

```yaml
outbounds:
  direct:  # 键名“direct”可自定义，协议值 direct 表示直连
    protocol: direct

routing:
  default_outbound: direct  # 引用上面定义的出站名
```

| 字段 | 说明 |
| --- | --- |
| `protocol` | 必填。选择下面列出的协议。 |
| `server` | 远端代理必填，填写域名或 IP。 |
| `port` | 远端代理必填，填写整数端口。 |
| `transport` | 可选。选择[传输方式](../transports/README.md)，默认 RAW (TCP)。使用内建传输的协议沿用其协议页说明。 |
| `security` | 可选。选择[安全方式](../security/README.md)。需要 TLS 或 REALITY 的场景应显式填写。 |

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
