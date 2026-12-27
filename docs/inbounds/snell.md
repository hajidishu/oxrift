# Snell 入站

在代理配置文件的 `inbounds` 下配置。Snell 在同一个 TCP 端口转发 TCP 和 UDP。

```yaml
inbounds:
  snell_edge:  # “snell_edge”为可自定义的入站名
    protocol: snell
    # wrapper:  # 可选，仅用于 RAW TCP
    #   type: shadowtls
    #   password: "replace-with-shadowtls-password"
    #   handshake_server: "www.example.com:443"
    listen: "0.0.0.0:44046"
    snell:
      version: 6
      mode: default  # 仅 v6 可填，可选 unshaped 或 unsafe-raw
      psk: "replace-with-your-snell-psk"
```

| 字段 | 说明 |
| --- | --- |
| `wrapper` | 可选。[ShadowTLS v3](../wrappers/shadowtls.md#入站) 仅支持 RAW TCP，不能搭配 REALITY。 |
| `security` | 启用 ShadowTLS 后，若对端还要求内层 TLS，可添加 [TLS 入站](../security/tls.md#入站)。 |
| `protocol` | 填 `snell`。 |
| `listen` | 必填，节点监听的 TCP 地址和端口。 |
| `snell.version` | 必填。填 `1` 到 `6`，与客户端一致。v1 和 v2 只转发 TCP。 |
| `snell.psk` | 必填。与客户端相同的预共享密钥。v6 需要 12 至 255 字节。 |
| `snell.mode` | 仅 v6 可用，省略时为 `default`。两端模式必须一致。 |

客户端使用原生 TCP 模式，可开启 TCP 连接复用。UDP 数据报按[路由](../routing.md)选择出站。v5 的 QUIC Proxy、v6 的 `default` 模式暂未实现。

## v6 模式

| `mode` | 行为 |
| --- | --- |
| `default` | 使用加密、填充和分段，v6 的默认模式。 |
| `unshaped` | 保留加密，关闭流量整形。 |
| `unsafe-raw` | 明文传输，不验证 PSK。仅用于隔离的测试网络。 |

> `unsafe-raw` 仍需填写格式有效的 `psk`，它不能防止未授权访问。请勿将此模式的监听端口直接暴露到公网。
