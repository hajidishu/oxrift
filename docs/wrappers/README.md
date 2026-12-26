# 外层封装

在 Shadowsocks 入站或出站中填写 `wrapper`。默认关闭，启用时两端选择同一种封装。

```yaml
wrapper:
  type: obfs
  mode: http
```

| `wrapper.type` | 用途 |
| --- | --- |
| [`obfs`](obfs.md) | simple-obfs 的 HTTP 或 TLS 格式封装。 |
| [`shadowtls`](shadowtls.md) | ShadowTLS v3，使用独立的外层密码。 |

仅支持 RAW TCP。原生 UDP 不经过封装，启用 [UoT](../outbounds/shadowsocks.md#udp-over-tcp) 后，UDP 随 TCP 传输。

`security` 和 `wrapper` 分别配置。仅在对端也要求额外的 TLS 时添加 `security.type: tls`。此时出站先连接外层封装，再在其中完成 TLS 握手，最后发送 Shadowsocks 数据。见 [TLS 与 ShadowTLS 组合示例](shadowtls.md#同时使用-tls)。
