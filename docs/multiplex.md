# 多路复用

`multiplex` 让多条应用连接共用一条到代理节点的连接。普通 VLESS 和 VMess AEAD 支持 sing-mux，客户端和服务端分别配置。省略该块时关闭。

## 客户端

把以下字段加到代理配置文件的 VLESS 或 VMess 出站下。

```yaml
multiplex:
  enabled: true
  protocol: h2mux
  max_connections: 2
  max_streams_per_connection: 8
  idle_timeout: "30s"
```

| 字段 | 说明 |
| --- | --- |
| `enabled` | 填 `true` 开启，默认 `false`。 |
| `protocol` | 可选 `h2mux`、`smux` 或 `yamux`，默认为 `h2mux`。`smux` 使用 v1。对端需要接受所选协议。 |
| `max_connections` | 此出站的承载连接上限，默认 2，范围 1–64。 |
| `max_streams_per_connection` | 每条承载连接的活跃子流上限，默认 8，范围 1–128。 |
| `idle_timeout` | 承载连接没有子流后保留多久，默认 `"30s"`。 |
| `padding` | 启用 sing-mux 填充，默认 `false`。 |

## 服务端

把以下字段加到代理配置文件的 [VLESS 或 VMess 入站](inbounds/README.md) 下。启用后，这个节点在原端口接受普通连接及 Mux 子流。子流按各自目标查路由，并计入进程并发额度。

```yaml
multiplex:
  enabled: true
  protocols: [h2mux, smux, yamux]
  max_streams_per_connection: 16
```

| 字段 | 说明 |
| --- | --- |
| `enabled` | 填 `true` 接受 sing-mux，默认 `false`。 |
| `protocols` | 允许的模式，省略时接受所有已实现的 sing-mux 模式。 |
| `max_streams_per_connection` | 每条承载连接的子流上限，默认 16，范围 1–128。客户端配置应小于或等于该值。 |
| `require_padding` | 填 `true` 要求客户端启用填充，默认 `false`。 |

sing-mux 承载 TCP 子流。Vision 使用自身的 TCP 转发流程。VLESS UDP 出站由 [`packet_encoding`](outbounds/vless.md) 选择原生 UDP 或 XUDP。`smux` v1 的慢子流在接收缓冲持续积压时可能被关闭。

Mihomo 客户端可设置 `smux.only-tcp: true`，让 UDP 使用节点原有的方式。sing-box 客户端可将启用了 Mux 的出站限制为 `network: tcp`。[Mihomo Mux](https://wiki.metacubex.one/en/config/proxies/#smux) · [sing-box VLESS](https://sing-box.sagernet.org/configuration/outbound/vless/#network)

### V2Node 托管节点

支持此功能的面板通过节点配置返回 `oxrift_multiplex`，对象字段与上表一致。节点配置未下发该字段时关闭。新子流按当前节点路由转发，已转发的子流沿用建立时选定的出站。
