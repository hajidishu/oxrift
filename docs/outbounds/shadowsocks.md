# Shadowsocks 出站

```yaml
outbounds:
  office:  # “office”为可自定义的出站名
    protocol: shadowsocks
    server: "proxy.example.net"
    port: 8388
    cipher: chacha20-ietf-poly1305
    password: "replace-with-your-shadowsocks-password"
    udp_over_tcp: false  # 对端支持时可开启
    # udp_over_tcp: { version: 1 }  # 要求 v1 时替换上一行
```

| 字段 | 说明 |
| --- | --- |
| `udp_over_tcp` | 可选，见 [UDP over TCP](#udp-over-tcp)。 |
| `cipher` | 必填。填写与服务端一致的算法，可使用经典 AEAD、AEAD-2022 AES 或 `2022-blake3-chacha20-poly1305`，见 [Shadowsocks 入站](../inbounds/shadowsocks.md)。 |
| `password` | 必填。经典 AEAD 填写服务端提供的密码。AEAD-2022 单用户填写 Base64 服务端密钥。AEAD-2022 AES 多用户填写 `服务端密钥:用户密钥`。 |

默认使用 Shadowsocks 自带的 TCP 与 UDP 传输及加密。服务端地址和端口见[出站通用字段](README.md)。

## UDP over TCP

默认关闭。填 `udp_over_tcp: true` 使用 v2，连接要求 v1 的节点时填 `udp_over_tcp: { version: 1 }`。服务端也要支持所选版本。v2 为每个目标创建一条 UDP 流，目标地址在流开头发送一次。
