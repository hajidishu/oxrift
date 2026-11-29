# mKCP

mKCP 用 UDP 承载可靠字节流。入站监听 UDP 端口，防火墙应放行相应 UDP 流量。可搭配 [TLS](../security/tls.md)。入站在 `local_nodes_file` 中配置，出站在 `outbounds` 中配置。

```yaml
transport:
  type: mkcp
  mode: modern
```

| 字段 | 说明 |
| --- | --- |
| `mode` | 默认 `modern`，对应新版 Xray 的默认 mKCP。和旧版 Xray 或 Mihomo 的 mKCP 互通时，填写 `legacy`。 |
| `mtu` | UDP 数据报大小上限，默认 1350 字节，范围 576 至 1460。 |
| `tti_ms` | 发送额度的刷新间隔，默认 50 毫秒，范围 10 至 100。 |
| `uplink_mb_per_sec` | 本机发送容量，默认 5 MiB/s。 |
| `downlink_mb_per_sec` | 本机接收容量，默认 20 MiB/s。 |
| `cwnd_multiplier` | 发送额度倍数，默认 1。 |
| `max_sending_window_bytes` | 单连接发送窗口上限，默认 2097152 字节。 |
| `seed` | `legacy` 专用。可填写字符串或引用本地密钥。两端填写同一个值。省略时用旧版默认校验和 XOR 封装。 |
| `header` | `legacy` 专用。默认 `none`，可填 `srtp`、`utp`、`wechat_video`、`dtls` 或 `wireguard`。两端应一致。 |

Mihomo 选用 VMess 的 `network: mkcp`。新版 Xray 对接 `legacy` 时，在 FinalMask 的 UDP 配置里启用 `mkcp-legacy`。如果还需要旧版包头，另加对应的 `mkcp-legacy` 项，并放在种子或默认封装项之后。

[Xray mKCP 配置](https://xtls.github.io/config/transports/mkcp.html) · [Mihomo mKCP 配置](https://wiki.metacubex.one/config/proxies/transport/#mkcp-opts)
