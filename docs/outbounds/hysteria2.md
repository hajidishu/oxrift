# Hysteria2 出站

```yaml
outbounds:
  fast:  # “fast”为可自定义的出站名
    protocol: hysteria2
    server: "proxy.example.net"
    port: 443
    password: "replace-with-your-hysteria2-password"
    security:
      type: tls
      server_name: "proxy.example.net"
    hysteria2:
      bandwidth:
        up_mbps: 30
        down_mbps: 100
      # obfs: { type: salamander, password: "replace-with-your-obfs-password" }
      # ports: [443, "20000-20010"]  # 启用端口跳跃时可省略顶层 port
      # hop_interval: "30s"
```

| 字段 | 说明 |
| --- | --- |
| `password` | 必填。Hysteria2 用户密码。 |
| `security` | 必填。使用 [TLS](../security/tls.md)，ALPN 默认是 `h3`。私有 CA 可用 `ca_file`。 |
| `hysteria2.bandwidth.up_mbps` | 客户端上传带宽，单位为 Mbps。默认 `0`。填写正数且服务端允许带宽协商时，客户端以配置值和服务端接收上限中的较小值运行 Brutal，否则使用 BBR。 |
| `hysteria2.bandwidth.down_mbps` | 向服务端申报的下载带宽，单位为 Mbps。默认 `0`，此时服务端自行选择发送端拥塞控制。 |
| `hysteria2.ports` | 可选。填写端口和范围列表，如 `[443, "20000-20010"]`。填写后从列表选择初始端口，顶层 `port` 可省略。 |
| `hysteria2.hop_interval` | 默认 `30s`，最短 `5s`。每次切换到列表中的另一端口。 |
| `hysteria2.obfs` | 可选。填写 `{ type: salamander, password: "replace-with-your-obfs-password" }`。混淆密码与服务端一致。 |

连接通过内置 QUIC 建立。配置端口跳跃时，把列表里的 UDP 端口转发到服务端同一个 Hysteria2 UDP 监听。切换期间保留 QUIC 连接以及其中的 TCP 流和 UDP 会话。
