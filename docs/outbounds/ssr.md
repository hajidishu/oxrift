# ShadowsocksR 出站

用于连接已有的 SSR 节点，参数与[入站](../inbounds/ssr.md)一致。原生 UDP 要求对端开启 UDP 转发。

```yaml
outbounds:
  legacy:  # 自定义出站名，供 routing 引用
    protocol: ssr
    server: "ssr.example.com"
    port: 8388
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
| `protocol` | 填 `ssr`，也接受 `shadowsocksr`。 |
| `server`、`port` | 必填，节点地址与端口。 |
| `cipher`、`password` | 必填，与节点加密方法和密码一致。例如 `aes-256-cfb`、`aes-128-ctr`、`chacha20-ietf`。 |
| `ssr.protocol` | 必填。常见值有 `origin`、`auth_sha1_v4`、`auth_aes128_md5`、`auth_aes128_sha1`、`auth_chain_a`、`auth_chain_b`。 |
| `ssr.protocol_param` | 可选。适用于 auth_aes128 和 auth_chain，格式为 `数字ID:用户密钥`。 |
| `ssr.obfs` | 必填。可选 `plain`、`http_simple`、`http_post`、`http_mix`、`tls1.2_ticket_auth`、`tls1.2_ticket_fastauth`。 |
| `ssr.obfs_param` | 可选，按节点要求填写混淆参数。 |

完整的加密方法和协议列表见[入站参数](../inbounds/ssr.md#兼容选项)。SSR 使用自身的封装，省略 `security`、`wrapper` 和 `transport`。这些旧协议和加密方法用于兼容既有节点，新部署建议使用现代认证加密协议。
