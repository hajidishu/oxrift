# Hysteria2 入站

在代理配置文件的 `inbounds` 下配置。Hysteria2 在 UDP 端口上使用 QUIC 和 TLS，可转发 TCP 和 UDP。放行监听端口的 UDP 流量。

```yaml
inbounds:
  fast:  # “fast”为可自定义的入站名
    protocol: hysteria2
    listen: "0.0.0.0:443"
    user_set: hy2_users  # 引用下方同名用户集合
    security:
      type: tls
      certificate_file: "./certs/fullchain.pem"
      private_key: { file: "./certs/privkey.pem" }
    hysteria2:
      bandwidth:
        up_mbps: 100
        down_mbps: 200
      ignore_client_bandwidth: false
      # obfs: { type: salamander, password: "replace-with-your-obfs-password" }

user_sets:
  hy2_users:  # “hy2_users”为可自定义的用户集合名
    alice:  # “alice”为可自定义的用户名
      password: "replace-with-your-hysteria2-password"
      # speed_limit: "100Mbps"  # 可选，用户速率上限
      # device_limit: 2  # 可选，同时在线的来源 IP 数上限
```

| 字段 | 说明 |
| --- | --- |
| `protocol` | 填 `hysteria2`。 |
| `listen` | 必填，节点监听的 UDP 地址和端口。 |
| `user_set` | 必填。用户以 `password` 认证，可另设 `speed_limit` 和 `device_limit`。 |
| `security` | 必填。使用 [TLS](../security/tls.md)，ALPN 默认是 `h3`。 |
| `hysteria2.bandwidth.up_mbps` | 服务端发送上限，对应客户端**下载**。单位为 Mbps，默认 `0`，表示不设置上限。 |
| `hysteria2.bandwidth.down_mbps` | 服务端接收上限，对应客户端**上传**。单位为 Mbps，默认 `0`，表示不设置上限。 |
| `hysteria2.ignore_client_bandwidth` | 默认 `false`。设为 `true` 时，服务端使用 BBR，并请客户端使用自己的自适应拥塞控制。 |
| `hysteria2.obfs` | 可选。填写 `{ type: salamander, password: "replace-with-your-obfs-password" }`。混淆密码与客户端一致。 |

客户端申报下载带宽且服务端接受申报时，服务端以客户端申报值和自身发送上限中的较小值运行 Brutal。客户端未申报下载带宽时，服务端使用 BBR。带宽设置参与 Brutal 协商，用户级限速用 `speed_limit`。

入站 UDP 数据报按[路由](../routing.md)选择出站。面板管理的节点见 [V2Node](../panels/v2node.md)。
