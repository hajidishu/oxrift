# TUIC 入站

在代理配置文件的 `inbounds` 下配置。TUIC v5 在 UDP 端口上使用 QUIC 和 TLS，可转发 TCP 和 UDP。

```yaml
inbounds:
  edge:  # “edge”为可自定义的入站名
    protocol: tuic
    listen: "0.0.0.0:443"
    user_set: tuic_users  # 引用下方同名用户集合
    security:
      type: tls
      certificate_file: "./certs/fullchain.pem"
      private_key: { file: "./certs/privkey.pem" }
    tuic:
      congestion_control: bbr
      # congestion_control: { brutal_mbps: 50 }  # 用此行替换上面的 bbr 才启用 Brutal
      zero_rtt_handshake: false

user_sets:
  tuic_users:  # “tuic_users”为可自定义的用户集合名
    alice:  # “alice”为可自定义的用户名
      uuid: "6150df68-2534-47d9-b580-cbda8cf744c3"
      password: "replace-with-your-tuic-password"
      # speed_limit: "100Mbps"  # 可选，用户速率上限
      # device_limit: 2  # 可选，同时在线的来源 IP 数上限
```

| 字段 | 说明 |
| --- | --- |
| `protocol` | 填 `tuic`，使用 TUIC v5。 |
| `listen` | 必填，节点监听的 UDP 地址和端口。 |
| `user_set` | 必填。每个用户填写 `uuid` 和 `password`，可另设 `speed_limit` 和 `device_limit`。 |
| `security` | 必填。使用 [TLS](../security/tls.md)，ALPN 默认是 `h3`。 |
| `tuic.congestion_control` | 服务端发送端拥塞控制。可填 `bbr`、`cubic`、`new_reno`，或 `{ brutal_mbps: 50 }` 启用 Brutal。默认 `bbr`。 |
| `tuic.congestion_control.brutal_mbps` | Brutal 的服务端目标发送速率，单位为 Mbps，必填正数。对应客户端的下载方向。 |
| `tuic.zero_rtt_handshake` | 默认 `false`。允许支持会话恢复的客户端发送 TLS 早期数据。转发从 TUIC 认证成功后开始。 |

客户端可以使用自己的拥塞控制算法。服务端按每个 UDP 会话收到的包选择响应方式，支持 QUIC Datagram 和单向流。入站 UDP 数据报按[路由](../routing.md)选择出站。面板管理的节点见 [V2Node](../panels/v2node.md)。
