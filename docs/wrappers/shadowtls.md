# ShadowTLS v3

ShadowTLS v3 可用于 Shadowsocks、Snell、VLESS、VMess、Trojan 和 AnyTLS 的 RAW TCP 连接。把 `wrapper` 放在节点的 `protocol` 同级。两端使用相同的 `wrapper.password`，代理协议自身的凭据另行配置。

> ShadowTLS 验证外层握手和数据完整性，握手结束后不为代理数据提供加密。使用 Trojan、AnyTLS 或未启用 VLESS Encryption 的 VLESS 时，建议两端[同时启用 TLS](#同时使用-tls)，否则代理凭据和未加密的业务数据可能暴露。

## 入站

```yaml
inbounds:
  ss_edge:  # 可自定义的入站名
    protocol: shadowsocks
    listen: "0.0.0.0:443"
    cipher: aes-256-gcm
    password: "replace-with-shadowsocks-password"
    wrapper:
      type: shadowtls
      version: 3
      password: "replace-with-shadowtls-password"
      handshake_server: "www.example.com:443"  # 替换为可访问的 TLS 1.3 站点
      strict: true
```

| 字段 | 说明 |
| --- | --- |
| `type` | 填写 `shadowtls`。 |
| `version` | 默认 `3`，仅支持 v3。 |
| `password` | 必填。此入站的所有用户共享一个外层密码。 |
| `handshake_server` | 必填。握手目标的域名或 IP 和端口。请勿指向本入站自身。 |
| `strict` | 默认 `true`，要求目标站协商 TLS 1.3。设为 `false` 可放宽入站的版本检查。 |

未通过外层认证的普通 TLS 握手会转发到固定的 `handshake_server`。多用户节点仍通过内层代理协议的用户集合区分账号、计费和限速。

## 出站

```yaml
outbounds:
  ss_proxy:  # 可自定义的出站名，供 routing 引用
    protocol: shadowsocks
    server: "proxy.example.net"  # 替换为代理服务器地址
    port: 443
    cipher: aes-256-gcm
    password: "replace-with-shadowsocks-password"
    wrapper:
      type: shadowtls
      version: 3
      password: "replace-with-shadowtls-password"
      server_name: "www.example.com"  # 填写握手目标站的证书域名
      # ca_file: "./certs/ca.pem"  # 私有证书颁发机构
```

| 字段 | 说明 |
| --- | --- |
| `type` | 填写 `shadowtls`。 |
| `version` | 默认 `3`，仅支持 v3。 |
| `password` | 必填。与入站的 `wrapper.password` 相同。 |
| `server_name` | 必填。用于 SNI 和验证握手站证书，填写域名，不含端口。 |
| `ca_file` | 可选。额外信任的 PEM 证书文件，仅用于本地配置。 |

Oxrift 出站要求握手站支持 TLS 1.3，并验证证书链和域名。入站放宽版本检查不会改变这一要求。

## 协议搭配

| 协议 | 配置要点 |
| --- | --- |
| [Shadowsocks](../outbounds/shadowsocks.md) | 经典 AEAD 和 2022 均支持。与 simple-obfs 二选一。 |
| [Snell](../outbounds/snell.md) | 保留 `snell.psk` 和版本配置。v6 的 `mode` 必须与对端一致。 |
| [VMess](../outbounds/vmess.md) | 建议使用 `auto`、`aes-128-gcm` 或 `chacha20-poly1305` 加密。 |
| [VLESS](../outbounds/vless.md) | 可搭配 VLESS Encryption。使用 Vision 时必须同时启用 VLESS Encryption。 |
| [Trojan](../outbounds/trojan.md)、[AnyTLS](../outbounds/anytls.md) | 对端只用 ShadowTLS 时省略 `security`。对端另有内层 TLS 时，两边都要配置。 |

使用 sing-box 1.14.7 的 AnyTLS 出站连接 Oxrift 时，客户端要求 AnyTLS 自身启用 TLS。请在 Oxrift 入站同时配置 `security.type: tls` 和 `wrapper.type: shadowtls`。Mihomo 的单层 ShadowTLS 配置则省略 Oxrift 的 `security`。

## 传输与 UDP

仅支持 RAW TCP，省略 `transport` 即可。每个节点只能选择一种 `wrapper`，不能搭配 REALITY。

通过 TCP 承载的 UDP 会经过 ShadowTLS。Shadowsocks 的原生 UDP 走独立通道，如需一起封装，在 Shadowsocks 入站和出站分别启用 [UDP over TCP](../outbounds/shadowsocks.md#udp-over-tcp)。

## 同时使用 TLS

如果对端在 ShadowTLS 内还要求完整的 TLS 连接，在上面的节点内添加与 `wrapper` 同级的 `security`。只要求 ShadowTLS 的节点请省略 `security`。

入站使用代理服务器自己的证书和私钥。

```yaml
security:
  type: tls
  certificate_file: "./certs/proxy.pem"
  private_key: { file: "./certs/proxy.key" }
```

出站分别校验两个域名。外层 `wrapper.server_name` 对应握手站，内层 `security.server_name` 对应代理服务器。两层的 `ca_file` 也分别配置。

```yaml
security:
  type: tls
  server_name: "proxy.example.net"
wrapper:
  type: shadowtls
  password: "replace-with-shadowtls-password"
  server_name: "www.example.com"
```
