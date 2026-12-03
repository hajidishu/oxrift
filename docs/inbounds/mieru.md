# Mieru 入站

```yaml
inbounds:
  edge:  # “edge”为可自定义的入站名
    protocol: mieru
    listen: "0.0.0.0:2012"
    user_set: mieru_users  # 引用下方同名用户集合
    mieru:
      network: tcp
      # mtu: 1400  # 改用 network: udp 后可调整
      require_user_hint: true

user_sets:
  mieru_users:  # “mieru_users”为可自定义的用户集合名
    alice:  # “alice”为可自定义的用户名，客户端填同一名称
      password: "replace-with-a-long-password"
      # speed_limit: "100Mbps"  # 可选，用户速率上限
      # device_limit: 2  # 可选，同时在线的来源 IP 数上限
```

| 字段 | 说明 |
| --- | --- |
| `protocol` | 填 `mieru`。 |
| `listen` | 必填，监听地址和端口，使用 `mieru.network` 选择的网络。 |
| `user_set` | 必填。用户集合的键是用户名，每个用户填写 `password`。 |
| `mieru.network` | `tcp`（默认）或 `udp`，客户端使用相同网络。两种网络都可代理 TCP 和 UDP。 |
| `mieru.mtu` | UDP 模式下的 MTU，默认 `1400`，范围 `1280–1500`。 |
| `mieru.require_user_hint` | 默认 `false`。启用后只接受发送用户提示的客户端。 |

Mieru 使用协议自带的加密和会话层。使用 [V2Node](../panels/v2node.md) 托管时，用户名和密码以面板订阅为准。
