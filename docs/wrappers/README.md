# 外层封装

在入站或出站中填写 `wrapper`。默认关闭，启用时两端选择同一种封装。

```yaml
wrapper:
  type: obfs
  mode: http
```

| `wrapper.type` | 用途 |
| --- | --- |
| [`obfs`](obfs.md) | 仅用于 Shadowsocks，可选 HTTP 或 TLS 格式。 |
| [`shadowtls`](shadowtls.md) | 适用于 Shadowsocks、Snell、VLESS、VMess、Trojan 和 AnyTLS。 |

仅支持 RAW TCP。通过 TCP 承载的 UDP 也经过封装。Shadowsocks 的原生 UDP 走独立通道。

`security` 和 `wrapper` 分别配置。仅在对端也要求额外的 TLS 时添加 `security.type: tls`。此时出站先连接外层封装，再在其中完成 TLS 握手，最后发送代理协议数据。见 [TLS 与 ShadowTLS 组合示例](shadowtls.md#同时使用-tls)。
