# VMess 出站

```yaml
outbounds:
  vmess_edge:  # “vmess_edge”为可自定义的出站名
    protocol: vmess
    server: "proxy.example.net"
    port: 443
    uuid: "6150df68-2534-47d9-b580-cbda8cf744c3"
    cipher: aes-128-gcm
    packet_encoding: native  # 对端支持 XUDP 时可填 xudp
    transport: { type: raw }
    security:
      type: tls
      server_name: "proxy.example.net"
    multiplex:
      enabled: false  # 对端支持 sing-mux 时设为 true
      protocol: h2mux
```

| 字段 | 说明 |
| --- | --- |
| `server` | 必填。服务端地址。 |
| `port` | 必填。服务端端口。 |
| `uuid` | 必填。填写服务端分配的 UUID。 |
| `packet_encoding` | 默认 `native`。对端支持 XUDP 时可填 `xudp`。 |
| `cipher` | 默认 `auto`，使用 `aes-128-gcm`。还可选 `chacha20-poly1305`、`none` 或 `zero`。 |
| `transport` | 示例使用 [RAW](../transports/raw.md)，按服务端的[传输方式](../transports/README.md)填写。 |
| `security` | 示例使用 [TLS 出站](../security/tls.md#出站)，按服务端配置填写。 |
| `multiplex` | 可选。对端接受时启用 [sing-mux](../multiplex.md#客户端)。 |

VMess AEAD 支持 TCP 和原生 UDP。连接新版 Xray 时使用 `aes-128-gcm` 或 `chacha20-poly1305`。`none` 保留头部认证，TCP 数据直接传输，UDP 保留分帧。`zero` 仅用于 TCP。

使用 AEAD 数据加密时，每个方向最多传输 65,536 个数据块。达到上限后连接会关闭。

填写 `udp_over_tcp: true` 可启用 [UDP over TCP](../udp-over-tcp.md)。服务端也需要支持此扩展。启用时请省略 `packet_encoding`。
