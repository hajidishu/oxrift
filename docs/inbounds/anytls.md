# AnyTLS 入站

在 `nodes.yaml` 中配置。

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
      password: "replace-with-a-long-password"
```

| 字段 | 说明 |
| --- | --- |
| `user_set` | 必填。引用本地用户集合。 |
| `user_sets.<集合>.<用户>.password` | 必填。填写密码字符串，或通过 `env`、`file` 引用密码。同一集合中每个账号使用不同密码。 |
| `anytls.padding_scheme` | 可选。使用 YAML 多行字符串填写 [AnyTLS 填充方案](https://github.com/anytls/anytls-go/blob/main/docs/protocol.md#cmdupdatepaddingscheme)。省略时使用协议默认方案。 |

AnyTLS 使用 TCP 和 [TLS](../security/tls.md)。同一条 TLS 连接可以承载多个流。UDP 通过 UDP over TCP v2 转发，按实际 UDP 目标匹配路由。

使用 V2Node 托管时，在面板选择 AnyTLS 并提供 TLS 证书和私钥。Oxrift 从面板拉取监听配置、填充方案和用户列表。订阅中的用户 UUID 用作 AnyTLS 密码。见 [V2Node](../panels/v2node.md)。
