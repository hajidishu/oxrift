# Snell 出站

在代理配置文件的 `outbounds` 下配置。

```yaml
outbounds:
  snell_node:  # “snell_node”为可自定义的出站键
    protocol: snell
    # wrapper:  # 可选，仅用于 RAW TCP
    #   type: shadowtls
    #   password: "replace-with-shadowtls-password"
    #   server_name: "www.example.com"
    server: "proxy.example.net"
    port: 44046
    snell:
      version: 4
      # mode: unshaped  # 改用 version: 6 时必填
      psk: "replace-with-your-snell-psk"
```

| 字段 | 说明 |
| --- | --- |
| `wrapper` | 可选。[ShadowTLS v3](../wrappers/shadowtls.md#出站) 仅支持 RAW TCP，不能搭配 REALITY。 |
| `security` | 启用 ShadowTLS 后，若对端还要求内层 TLS，可添加 [TLS 出站](../security/tls.md#出站)。 |
| `snell.version` | 必填。填 `1` 到 `6`，与服务端一致。v1 和 v2 只转发 TCP。 |
| `snell.psk` | 必填。与服务端相同的预共享密钥。 |
| `snell.mode` | v6 必填，填 `unshaped`，并在服务端配置相同模式。其他版本省略。 |

Snell 自带 TCP 传输和加密。v3 到 v6 的 UDP 报文通过 TCP 承载。出站每次建立新的承载连接，使用原生 Snell。
