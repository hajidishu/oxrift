# AnyTLS 入站

```yaml
nodes:
  edge:
    protocol: anytls
    listen: "0.0.0.0:443"
    user_set: edge_users
    security:
      type: tls
      certificate_file: "./certs/edge.crt"
      private_key:
        file: "./certs/edge.key"

user_sets:
  edge_users:
    alice:
      password:
        env: ANYTLS_ALICE_PASSWORD
```

| 字段 | 说明 |
| --- | --- |
| `user_set` | 必填。引用本地用户集合。 |
| `password` | 每个用户必填。填写密码或秘密引用。 |

AnyTLS 使用自带的 TCP 会话层。证书等外层参数按 [TLS](../security/tls.md) 配置。
