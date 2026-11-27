# Shadowsocks 入站

经典 AEAD 节点用 `cipher` 和 `password` 配置一组共享凭据。

```yaml
nodes:
  edge:
    protocol: shadowsocks
    listen: "0.0.0.0:8388"
    cipher: chacha20-ietf-poly1305
    password:
      env: SS_PASSWORD
```

| 字段 | 说明 |
| --- | --- |
| `cipher` | 必填。经典 AEAD 使用 `aes-128-gcm`、`aes-256-gcm` 或 `chacha20-ietf-poly1305`。2022 多用户使用 `2022-blake3-aes-128-gcm` 或 `2022-blake3-aes-256-gcm`。 |
| `password` | 经典 AEAD 必填。填写密码或秘密引用。 |
| `server_key` | 2022 多用户必填。填写 Base64 服务端密钥或秘密引用。 |
| `user_set` | 2022 多用户必填。引用用户集合，每个用户用 `key` 指定 Base64 用户密钥或秘密引用。 |

2022 的 AES-128 和 AES-256 分别使用 16 和 32 字节的原始密钥，再编码为 Base64。节点使用协议自带的 TCP 与 UDP 传输及加密。 [Shadowsocks AEAD 2022 规范](https://shadowsocks.org/doc/sip022.html)
