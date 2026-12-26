# Trojan 入站

在代理配置文件的 `inbounds` 下配置。

```yaml
inbounds:
  trojan_edge:  # “trojan_edge”为可自定义的入站名
    protocol: trojan
    # wrapper:  # 可选，仅用于 RAW TCP
    #   type: shadowtls
    #   password: "replace-with-shadowtls-password"
    #   handshake_server: "www.example.com:443"
    listen: "0.0.0.0:443"
    user_set: trojan_users  # 引用下方同名用户集合
    transport: { type: raw }
    security:
      type: tls
      certificate_file: "./certs/edge.crt"
      private_key:
        file: "./certs/edge.key"

user_sets:
  trojan_users:  # “trojan_users”为可自定义的用户集合名
    alice:  # “alice”为可自定义的用户名
      password: "replace-with-a-long-password"
      # speed_limit: "100Mbps"  # 可选，用户速率上限
      # device_limit: 2  # 可选，同时在线的来源 IP 数上限
```

| 字段 | 说明 |
| --- | --- |
| `wrapper` | 可选。[ShadowTLS v3](../wrappers/shadowtls.md#入站) 仅支持 RAW TCP，不能搭配 REALITY。 |
| `protocol` | 填 `trojan`。 |
| `listen` | 必填，节点监听地址和端口。 |
| `user_set` | 必填，引用用户集合，每个用户使用不同的 `password`。 |
| `transport` | 可选，默认 [RAW](../transports/raw.md)，其他选项见[传输配置](../transports/README.md)。 |
| `security` | 通常填写 [TLS](../security/tls.md#入站) 或 [REALITY](../security/reality.md#入站)。仅当对端只用 ShadowTLS 时可省略，此时代理凭据和数据缺少传输加密。 |

支持 TCP 和 UDP。UDP 按每个数据包的目标地址匹配路由。使用 [V2Node](../panels/v2node.md) 托管时，订阅中的用户 UUID 用作密码。
