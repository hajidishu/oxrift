# Trojan 入站

在 `nodes.yaml` 中配置。

```yaml
nodes:
  trojan_edge:
    protocol: trojan
    listen: "0.0.0.0:443"
    user_set: trojan_users
    security:
      type: tls
      certificate_file: "./certs/edge.crt"
      private_key:
        file: "./certs/edge.key"

user_sets:
  trojan_users:
    alice:
      password: "replace-with-a-long-password"
```

`user_set` 必填。每个用户填写不同的 `password`，也可通过 `env` 或 `file` 引用密码。Trojan 需要加密传输，证书设置见 [TLS](../security/tls.md)。

支持 TCP 和 UDP。UDP 按每个数据包的目标地址匹配路由。使用 [V2Node](../panels/v2node.md) 托管时，订阅中的用户 UUID 用作密码。
