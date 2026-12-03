# Shadowsocks 入站

经典 AEAD 使用 `password`。AEAD-2022 使用 Base64 预共享密钥，配置在 `server_key`。

```yaml
inbounds:
  edge:  # “edge”为可自定义的入站名
    protocol: shadowsocks
    listen: "0.0.0.0:8388"
    cipher: 2022-blake3-chacha20-poly1305
    server_key: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="  # 替换为自己的 Base64 密钥
```

| 字段 | 说明 |
| --- | --- |
| `cipher` | 经典 AEAD 支持 `aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`。AEAD-2022 支持 `2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`、`2022-blake3-chacha20-poly1305`。 |
| `password` | 经典 AEAD 必填。填写密码。 |
| `server_key` | AEAD-2022 必填。填写 Base64 密钥。AES-128 使用 16 字节原始密钥，AES-256 和 ChaCha20 使用 32 字节。 |
| `user_set` | 可选。两种 AEAD-2022 AES 支持多用户，每位用户在集合中填写 Base64 `key`。AEAD-2022 ChaCha20 使用单个共享密钥。 |

节点使用协议自带的 TCP 与 UDP 传输及加密。[Shadowsocks AEAD-2022 规范](https://shadowsocks.org/doc/sip022.html)

经典 AEAD 多用户节点由 [V2Node](../panels/v2node.md) 托管，用户密码随订阅下发。

填写 `udp_over_tcp: true` 可启用 [UDP over TCP](../udp-over-tcp.md)。
