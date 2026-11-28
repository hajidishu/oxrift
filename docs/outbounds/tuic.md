# TUIC 出站

```yaml
outbounds:
  edge:
    protocol: tuic
    server: "proxy.example.net"
    port: 443
    uuid: { env: TUIC_UUID }
    password: { env: TUIC_PASSWORD }
    security:
      type: tls
      server_name: "proxy.example.net"
    tuic:
      congestion_control: bbr
      udp_relay_mode: native
```

| 字段 | 说明 |
| --- | --- |
| `uuid`、`password` | 必填。填写服务端分配的 TUIC v5 凭据。 |
| `security` | 必填。使用 [TLS](../security/tls.md)，ALPN 默认是 `h3`。私有 CA 可用 `ca_file`。 |
| `tuic.congestion_control` | 客户端发送端拥塞控制，可选 `bbr`、`cubic`、`new_reno`。默认 `bbr`。 |
| `tuic.udp_relay_mode` | 默认 `native`，使用 QUIC Datagram。`quic` 使用单向 QUIC 流并重传丢失的数据。 |

连接通过内置 QUIC 建立，同一出站复用连接来转发 TCP 和 UDP。
