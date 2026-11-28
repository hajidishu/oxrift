# TUIC 入站

在 `local-nodes.yaml` 中配置。TUIC v5 在 UDP 端口上使用 QUIC 和 TLS，可转发 TCP 和 UDP。

```yaml
nodes:
  edge:
    protocol: tuic
    listen: "0.0.0.0:443"
    user_set: tuic_users
    security:
      type: tls
      certificate_file: "./certs/fullchain.pem"
      private_key: { file: "./certs/privkey.pem" }
    tuic:
      congestion_control: bbr

user_sets:
  tuic_users:
    alice:
      uuid: { env: TUIC_ALICE_UUID }
      password: { env: TUIC_ALICE_PASSWORD }
```

| 字段 | 说明 |
| --- | --- |
| `user_set` | 必填。每个用户填写 `uuid` 和 `password`，可另设 `speed_limit` 和 `device_limit`。 |
| `security` | 必填。使用 [TLS](../security/tls.md)，ALPN 默认是 `h3`。 |
| `tuic.congestion_control` | 服务端发送端拥塞控制，可选 `bbr`、`cubic`、`new_reno`。手动节点默认 `bbr`。 |
| `tuic.zero_rtt_handshake` | 默认 `false`。允许支持会话恢复的客户端发送 TLS 早期数据。转发从 TUIC 认证成功后开始。 |

服务端按每个 UDP 会话收到的包选择响应方式，支持 QUIC Datagram 和单向流。入站 UDP 会话使用直连出站。面板管理的节点见 [V2Node](../panels/v2node.md)。
