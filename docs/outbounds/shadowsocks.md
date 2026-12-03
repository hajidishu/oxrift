# Shadowsocks 出站

```yaml
outbounds:
  office:  # “office”为可自定义的出站名
    protocol: shadowsocks
    server: "proxy.example.net"
    port: 8388
    cipher: chacha20-ietf-poly1305
    password: "replace-with-your-shadowsocks-password"
```

| 字段 | 说明 |
| --- | --- |
| `cipher` | 必填。填写与服务端一致的算法，可使用经典 AEAD、AEAD-2022 AES 或 `2022-blake3-chacha20-poly1305`，见 [Shadowsocks 入站](../inbounds/shadowsocks.md)。 |
| `password` | 必填。经典 AEAD 填写服务端提供的密码。AEAD-2022 单用户填写 Base64 服务端密钥。AEAD-2022 AES 多用户填写 `服务端密钥:用户密钥`。 |

默认使用 Shadowsocks 自带的 TCP 与 UDP 传输及加密。服务端地址和端口见[出站通用字段](README.md)。

填写 `udp_over_tcp: true` 可启用 [UDP over TCP](../udp-over-tcp.md)。
