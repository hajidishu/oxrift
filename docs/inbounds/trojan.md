# Trojan 入站

在代理配置文件的 `inbounds` 下配置。

```yaml
inbounds:
  trojan_edge:  # “trojan_edge”为可自定义的入站名
    protocol: trojan
    listen: "0.0.0.0:443"
    user_set: trojan_users  # 引用下方同名用户集合
    security:
      type: tls
      certificate_file: "./certs/edge.crt"
      private_key:
        file: "./certs/edge.key"

user_sets:
  trojan_users:  # “trojan_users”为可自定义的用户集合名
    alice:  # “alice”为可自定义的用户名
      password: "replace-with-a-long-password"
```

`user_set` 必填。每个用户填写不同的 `password`，也可通过 `env` 或 `file` 引用密码。Trojan 需要加密传输，证书设置见 [TLS](../security/tls.md)。

支持 TCP 和 UDP。UDP 按每个数据包的目标地址匹配路由。使用 [V2Node](../panels/v2node.md) 托管时，订阅中的用户 UUID 用作密码。
