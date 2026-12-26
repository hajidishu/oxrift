# VMess 出站

```yaml
outbounds:
  vmess_edge:  # “vmess_edge”为可自定义的出站名
    protocol: vmess
    # wrapper:  # 可选，仅用于 RAW TCP
    #   type: shadowtls
    #   password: "replace-with-shadowtls-password"
    #   server_name: "www.example.com"
    server: "proxy.example.net"
    port: 443
    uuid: "6150df68-2534-47d9-b580-cbda8cf744c3"
    cipher: aes-128-gcm
    packet_encoding: native  # 对端支持 XUDP 时可填 xudp
    transport: { type: raw }
    security:
      type: tls
      server_name: "proxy.example.net"
    # udp_over_tcp: { version: 2 }  # 启用时省略 packet_encoding
    multiplex:
      enabled: false  # 对端支持 sing-mux 时设为 true
      protocol: h2mux
      max_connections: 2
      max_streams_per_connection: 8
      idle_timeout: "30s"
      padding: false
```

| 字段 | 说明 |
| --- | --- |
| `wrapper` | 可选。[ShadowTLS v3](../wrappers/shadowtls.md#出站) 仅支持 RAW TCP，不能搭配 REALITY。 外层不加密业务数据，建议使用 VMess 加密。 |
| `server` | 必填。服务端地址。 |
| `port` | 必填。服务端端口。 |
| `uuid` | 必填。填写服务端分配的 UUID。 |
| `packet_encoding` | 默认 `native`。对端支持 XUDP 时可填 `xudp`。 |
| `cipher` | 默认 `auto`，使用 `aes-128-gcm`。还可选 `chacha20-poly1305`、`none` 或 `zero`。 |
| `transport` | 示例使用 [RAW](../transports/raw.md)，按服务端的[传输方式](../transports/README.md)填写。 |
| `security` | 示例使用 [TLS 出站](../security/tls.md#出站)，按服务端配置填写。 |
| `udp_over_tcp` | 可选，见 [UDP over TCP](#udp-over-tcp)。 |
| `multiplex` | 可选，对端接受时启用[多路复用](#多路复用)。 |

VMess AEAD 支持 TCP 和原生 UDP。连接新版 Xray 时使用 `aes-128-gcm` 或 `chacha20-poly1305`。`none` 保留头部认证，TCP 数据直接传输，UDP 保留分帧。`zero` 仅用于 TCP。

使用 AEAD 数据加密时，每个方向最多传输 65,536 个数据块。达到上限后连接会关闭。

## UDP over TCP

默认关闭。填 `udp_over_tcp: true` 使用 v2，连接要求 v1 的节点时填 `udp_over_tcp: { version: 1 }`。服务端也要支持所选版本。v2 为每个目标创建一条 UDP 流，目标地址在流开头发送一次。

使用 UoT 时省略 `packet_encoding`。

## 多路复用

启用 `multiplex.enabled` 后，多条 TCP 应用连接共用到代理节点的连接。对端需要支持所选 sing-mux 模式。

| 字段 | 说明 |
| --- | --- |
| `multiplex.enabled` | 默认 `false`。 |
| `multiplex.protocol` | `h2mux`（默认）、`smux` v1 或 `yamux`。 |
| `multiplex.max_connections` | 此出站允许的承载连接数，默认 2，范围 1–64。 |
| `multiplex.max_streams_per_connection` | 每条承载的活跃子流上限，默认 8，范围 1–128，需在服务端限制以内。 |
| `multiplex.idle_timeout` | 空闲承载保留时间，默认 `"30s"`。 |
| `multiplex.padding` | 是否使用 sing-mux 填充，默认 `false`。 |
