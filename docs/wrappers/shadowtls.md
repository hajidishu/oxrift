# ShadowTLS v3

ShadowTLS 为 [Shadowsocks](../inbounds/shadowsocks.md) 的 TCP 连接增加一层握手认证。两端的 `wrapper.password` 必须一致。Shadowsocks 的密码或密钥单独配置，和外层密码分开使用。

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

未通过外层认证的普通 TLS 握手会转发到固定的 `handshake_server`。使用 AEAD-2022 AES 多用户时，仍由内层 [Shadowsocks 用户集合](../inbounds/shadowsocks.md) 区分用户、计费和限速。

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

## 传输与 UDP

仅支持 RAW TCP，省略 `transport` 即可。每个节点只能选择一种 `wrapper`。

原生 UDP 使用 Shadowsocks 自身的 UDP 通道。需要通过 ShadowTLS 转发 UDP 时，在入站和出站分别启用 [UDP over TCP](../outbounds/shadowsocks.md#udp-over-tcp)。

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
