# ShadowsocksR 入站

在同一端口监听 TCP 和 UDP。每个监听配置一组凭据，客户端的密码、加密方法、协议和混淆必须与服务端一致。

```yaml
inbounds:
  legacy:  # 自定义入站名，供 routing 引用
    protocol: ssr
    listen: "0.0.0.0:8388"
    cipher: aes-256-cfb
    password: "replace-with-your-password"
    ssr:
      protocol: auth_aes128_sha1
      # protocol_param: "1234:replace-with-user-key"
      obfs: plain
      # obfs_param: "www.example.com"
```

| 字段 | 说明 |
| --- | --- |
| `protocol` | 填 `ssr` 或 `shadowsocksr`。 |
| `listen` | 必填，监听地址与端口。 |
| `cipher`、`password` | 必填，节点加密方式和密码。 |
| `ssr.protocol` | 必填，SSR 内部协议。 |
| `ssr.protocol_param` | 可选。auth_aes128 和 auth_chain 可填一组 `数字ID:用户密钥`，两端同时填写或省略。 |
| `ssr.obfs` | 必填，TCP 混淆方式，无混淆时填 `plain`。 |
| `ssr.obfs_param` | 可选。HTTP 混淆入站可填写允许的 Host，多个域名用英文逗号分隔。 |

## 兼容选项

- 加密方法支持 AES-128/192/256 的 CFB、CTR、GCM 模式，例如 `aes-256-cfb`。另支持 `chacha20`、`chacha20-ietf`、`chacha20-ietf-poly1305`、`xchacha20-ietf-poly1305`、`salsa20`、`bf-cfb`、`rc4-md5`、`rc4-md5-6`。`none` 仅可搭配 auth_chain。
- 协议支持 `origin`、`auth_aes128_md5`、`auth_aes128_sha1`、`auth_sha1_v4`、`auth_chain_a` 至 `auth_chain_f`，以及旧版 `verify_simple`、`auth_simple`、`auth_sha1`、`auth_sha1_v2`。
- 混淆支持 `plain`、`http_simple`、`http_post`、`http_mix`、`tls1.2_ticket_auth` 和 `tls1.2_ticket_fastauth`。

SSR 的混淆仅用于 TCP。省略 `transport`、`wrapper` 和 `security`，不使用 `user_set`。参见[对应出站](../outbounds/ssr.md)。

> SSR 用于兼容已有节点。部分旧协议不验证数据完整性，TLS 票据混淆也不提供标准 TLS 的证书验证。新部署建议使用现代认证加密协议。
