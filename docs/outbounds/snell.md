# Snell 出站

在代理配置文件的 `outbounds` 下配置。

```yaml
outbounds:
  snell_node:  # “snell_node”为可自定义的出站键
    protocol: snell
    server: "proxy.example.net"
    port: 44046
    snell:
      version: 4
      psk: "replace-with-your-snell-psk"
```

| 字段 | 说明 |
| --- | --- |
| `snell.version` | 必填。填 `1`、`3`、`4` 或 `5`，与服务端一致。v1 只转发 TCP。 |
| `snell.psk` | 必填。与服务端相同的预共享密钥。 |

Snell 自带 TCP 传输和加密。v3、v4 和 v5 的 UDP 报文通过 TCP 承载。连接使用原生 Snell，服务端须允许关闭混淆和连接复用。
