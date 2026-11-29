# 出站通用字段

在 `outbounds` 下为每个出站取一个名称。[路由](../routing.md)和[出站组](../outbound-groups.md)使用这个名称选定出口。

```yaml
outbounds:
  direct:
    protocol: direct

routing:
  default_outbound: direct
```

| 字段 | 说明 |
| --- | --- |
| `protocol` | 必填。选择下面列出的协议。 |
| `server` | 远端代理必填，填写域名或 IP。 |
| `port` | 远端代理必填，填写整数端口。 |
| `transport` | 可选。选择[传输方式](../transports/README.md)，默认 RAW (TCP)。使用内建传输的协议沿用其协议页说明。 |
| `security` | 可选。选择[安全方式](../security/README.md)。需要 TLS 或 REALITY 的场景应显式填写。 |

出站名称和出站组名称在同一份配置中唯一。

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
