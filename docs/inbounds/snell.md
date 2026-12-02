# Snell 入站

在代理配置文件的 `inbounds` 下配置。Snell 用预共享密钥认证客户端，在同一个 TCP 端口转发 TCP 和 UDP。

```yaml
inbounds:
  snell_edge:  # “snell_edge”为可自定义的入站名
    protocol: snell
    listen: "0.0.0.0:44046"
    snell:
      version: 4
      psk: "replace-with-your-snell-psk"
```

| 字段 | 说明 |
| --- | --- |
| `snell.version` | 必填。填 `1`、`3`、`4` 或 `5`，与客户端一致。v1 只转发 TCP。 |
| `snell.psk` | 必填。与客户端相同的预共享密钥。 |

客户端使用原生 TCP 模式。配置 Mihomo 时关闭 `reuse` 并省略 `obfs-opts`。v5 支持原生 TCP 上的转发，QUIC Proxy 扩展暂未实现。UDP 数据报按[路由](../routing.md)选择出站。
