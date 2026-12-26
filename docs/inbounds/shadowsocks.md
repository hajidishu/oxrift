# Shadowsocks 入站

经典 AEAD 使用 `password`。AEAD-2022 使用 Base64 预共享密钥，配置在 `server_key`。

```yaml
inbounds:
  edge:  # “edge”为可自定义的入站名
    protocol: shadowsocks
    listen: "0.0.0.0:8388"
    cipher: 2022-blake3-aes-128-gcm
    server_key: "AAECAwQFBgcICQoLDA0ODw=="  # 替换为生成的 Base64 服务端密钥
    user_set: ss_users  # AES 多用户时引用下方集合，单用户可省略
    # security:  # 可选，双方启用额外 TLS 时填写
    #   type: tls
    #   certificate_file: "./certs/proxy.pem"
    #   private_key: { file: "./certs/proxy.key" }
    # wrapper:  # 以下两种封装选一种
    #   type: shadowtls
    #   version: 3
    #   password: "replace-with-shadowtls-password"
    #   handshake_server: "www.example.com:443"
    #   strict: true
    # wrapper: { type: obfs, mode: http }  # 对端启用 simple-obfs 时取消注释
    udp_over_tcp: false
    # 经典 AEAD 改用下面两项，并移除 server_key 和 user_set
    # cipher: chacha20-ietf-poly1305
    # password: "replace-with-your-shadowsocks-password"
    # 2022 ChaCha20 也用 server_key，原始密钥需为 32 字节，省略 user_set

user_sets:
  ss_users:  # “ss_users”为可自定义的用户集合名
    alice:  # “alice”为可自定义的用户名
      key: "EBESExQVFhcYGRobHB0eHw=="  # 替换为该用户的 Base64 密钥
      # speed_limit: "100Mbps"  # 可选，用户速率上限
      # device_limit: 2  # 可选，同时在线的来源 IP 数上限
```

| 字段 | 说明 |
| --- | --- |
| `protocol` | 填 `shadowsocks`。 |
| `listen` | 必填，在相同地址和端口监听 TCP 和 UDP。 |
| `security` | 可选。仅在对端启用额外的 [TLS](../security/tls.md#入站) 时填写。 |
| `wrapper` | 可选。[ShadowTLS v3](../wrappers/shadowtls.md#入站) 或 [simple-obfs](../wrappers/obfs.md#入站)，仅用于 TCP。 |
| `udp_over_tcp` | 可选，默认关闭。见 [UDP over TCP](#udp-over-tcp)。 |
| `cipher` | 经典 AEAD 支持 `aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`。AEAD-2022 支持 `2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`、`2022-blake3-chacha20-poly1305`。 |
| `password` | 经典 AEAD 必填。填写密码。 |
| `server_key` | AEAD-2022 必填。填写 Base64 密钥。AES-128 使用 16 字节原始密钥，AES-256 和 ChaCha20 使用 32 字节。 |
| `user_set` | 可选。两种 AEAD-2022 AES 支持多用户，每位用户在集合中填写 Base64 `key`。AEAD-2022 ChaCha20 使用单个共享密钥。 |

节点使用协议自带的 TCP 与 UDP 传输及加密。[Shadowsocks AEAD-2022 规范](https://shadowsocks.org/doc/sip022.html)

经典 AEAD 多用户节点由 [V2Node](../panels/v2node.md) 托管，用户密码随订阅下发。

## UDP over TCP

`udp_over_tcp: true` 允许客户端用 TCP 承载 UDP 报文，支持 UoT v1、v2 固定目标和 v2 多目标。默认 `false`。同一入站仍接受普通 TCP和原生 UDP，UDP 按每个报文的实际目标选路。

Mihomo 的 Shadowsocks 出站启用 UoT 时默认用 v1，sing-box 默认用 v2。 [Mihomo](https://wiki.metacubex.one/en/config/proxies/ss/#udp-over-tcp-version) · [sing-box](https://sing-box.sagernet.org/configuration/shared/udp-over-tcp/)
