# Shadowsocks 出站

```yaml
outbounds:
  office:  # “office”为可自定义的出站名
    protocol: shadowsocks
    server: "proxy.example.net"
    port: 8388
    cipher: chacha20-ietf-poly1305
    password: "replace-with-your-shadowsocks-password"
    # security:  # 与 plugin 二选一
    #   type: shadowtls
    #   version: 3
    #   password: "replace-with-shadowtls-password"
    #   server_name: "www.example.com"
    #   ca_file: "./certs/ca.pem"  # 可选
    # plugin: { type: obfs, mode: http, host: www.example.com }  # 对端启用时取消注释
    udp_over_tcp: false  # 对端支持时可开启
    # udp_over_tcp: { version: 1 }  # 要求 v1 时替换上一行
```

| 字段 | 说明 |
| --- | --- |
| `security` | 可选。使用 [ShadowTLS v3](../security/shadowtls.md#出站) 时省略 `plugin`。 |
| `plugin` | 可选，默认关闭。见 [simple-obfs](#simple-obfs)。 |
| `udp_over_tcp` | 可选，见 [UDP over TCP](#udp-over-tcp)。 |
| `cipher` | 必填。填写与服务端一致的算法，可使用经典 AEAD、AEAD-2022 AES 或 `2022-blake3-chacha20-poly1305`，见 [Shadowsocks 入站](../inbounds/shadowsocks.md)。 |
| `password` | 必填。经典 AEAD 填写服务端提供的密码。AEAD-2022 单用户填写 Base64 服务端密钥。AEAD-2022 AES 多用户填写 `服务端密钥:用户密钥`。 |

默认使用 Shadowsocks 自带的 TCP 与 UDP 传输及加密。服务端地址和端口见[出站通用字段](README.md)。

## simple-obfs

节点标注为 `obfs-http` 或 `obfs-tls` 时，分别填写 `http` 或 `tls`。

```yaml
plugin:
  type: obfs
  mode: tls  # http 或 tls，与服务端一致
  host: www.example.com  # 可选，默认使用 server
```

`host` 只用于封装，填写主机名或 IP，不含 URL 路径和端口。实际连接地址仍由 `server` 和 `port` 决定。

`type` 固定为 `obfs`。两种模式都只封装 TCP，包括通过 TCP 承载的 UoT。原生 UDP 保持不变。`tls` 模式不建立真实的 TLS 连接，无需证书，数据加密仍由 Shadowsocks 提供。

## UDP over TCP

默认关闭。填 `udp_over_tcp: true` 使用 v2，连接要求 v1 的节点时填 `udp_over_tcp: { version: 1 }`。服务端也要支持所选版本。v2 为每个目标创建一条 UDP 流，目标地址在流开头发送一次。
