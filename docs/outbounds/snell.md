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
      version: 6
      mode: default  # 仅 v6 可填，可选 unshaped 或 unsafe-raw
      psk: "replace-with-your-snell-psk"
```

| 字段 | 说明 |
| --- | --- |
| `wrapper` | 可选。[ShadowTLS v3](../wrappers/shadowtls.md#出站) 仅支持 RAW TCP，不能搭配 REALITY。 |
| `security` | 启用 ShadowTLS 后，若对端还要求内层 TLS，可添加 [TLS 出站](../security/tls.md#出站)。 |
| `snell.version` | 必填。填 `1` 到 `6`，与服务端一致。v1 和 v2 只转发 TCP。 |
| `snell.psk` | 必填。与服务端相同的预共享密钥。 |
| `snell.mode` | 仅 v6 可用，省略时为 `default`。两端模式必须一致。 |

Snell 使用 TCP 传输。v3 到 v6 的 UDP 报文通过 TCP 承载。出站每次建立新的承载连接，使用原生 Snell。

## v6 模式

| `mode` | 行为 |
| --- | --- |
| `default` | 使用加密、填充和分段，v6 的默认模式。 |
| `unshaped` | 保留加密，关闭流量整形。 |
| `unsafe-raw` | 明文传输，不验证 PSK。仅用于隔离的测试网络。 |

> `unsafe-raw` 仍需填写格式有效的 `psk`，它不能防止未授权访问。请勿将此模式的监听端口直接暴露到公网。
