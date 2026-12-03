# UDP over TCP

当客户端只能通过 TCP 连到代理节点时，可以把 UDP 报文放进代理的 TCP 连接。节点收到后再按实际目标转发 UDP。连接丢包时，TCP 重传会增加后续报文的延迟。

## 出站

以下示例为 Shadowsocks 节点开启 UoT，使用默认的 v2。上游入站也需要支持这个版本。

```yaml
outbounds:
  office:  # “office”为可自定义的出站名
    protocol: shadowsocks
    server: proxy.example.net
    port: 8388
    cipher: chacha20-ietf-poly1305
    password: "replace-with-your-shadowsocks-password"
    udp_over_tcp: true
```

连接使用 v1 的节点时，将 `udp_over_tcp: true` 改为 `udp_over_tcp: { version: 1 }`。出站省略该字段时保留协议原有行为。NaïveProxy 省略时只代理 TCP。Oxrift 的 v2 出站为每个目标创建一条 UDP 流，地址只在流开头发送一次。

## 入站

在 [Shadowsocks](inbounds/shadowsocks.md)、[SOCKS5](inbounds/socks5.md)、[NaïveProxy](inbounds/naive.md)、[VLESS](inbounds/vless.md) 或 [VMess](inbounds/vmess.md) 入站加上 `udp_over_tcp: true`。同一个监听端口会接受 v1、v2 固定目标、v2 多目标和普通 TCP 请求。支持原生 UDP 的协议也继续接受原生 UDP 请求。路由规则匹配每个 UDP 报文的真实目标。NaïveProxy 在 H2 使用 TCP，在 H3 使用 QUIC 可靠流。VLESS 使用 Vision 时，UDP 走 XUDP。

[AnyTLS](inbounds/anytls.md) 已内置 UoT v2，直接使用 AnyTLS 配置即可。

启用 UoT 后，Mihomo 的 Shadowsocks 出站默认用 v1，sing-box 默认用 v2。对接 Oxrift 入站时两个版本都可用。 [Mihomo Shadowsocks](https://wiki.metacubex.one/en/config/proxies/ss/#udp-over-tcp-version) · [sing-box UoT](https://sing-box.sagernet.org/configuration/shared/udp-over-tcp/)
