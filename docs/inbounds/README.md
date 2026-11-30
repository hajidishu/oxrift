# 入站通用字段

客户端在主配置的 `inbounds` 下为每个监听入口取一个名称。

```yaml
inbounds:
  local:
    protocol: socks5
    listen: "127.0.0.1:1080"
```

| 字段 | 说明 |
| --- | --- |
| `protocol` | 必填。选择下面列出的协议。 |
| `listen` | 必填。监听地址和端口，例如 `"127.0.0.1:1080"` 或 `"[::1]:1080"`。进程内的所有监听地址统一检查冲突。 |
| `user_set` | 手动节点使用，引用同一文件中的用户集合。是否必填由协议决定。 |
| `transport` | 可选。选择[传输方式](../transports/README.md)，默认 RAW (TCP)。使用内建传输的协议沿用其协议页说明。 |
| `security` | 可选。选择[安全方式](../security/README.md)。需要 TLS 或 REALITY 的场景应显式填写。 |
| `multiplex` | 可选。在普通 VLESS 或 VMess 入站接受 [sing-mux](../multiplex.md#服务端)。 |

## 手动节点

在 `server.yaml` 设置 `local_nodes_file: "./local-nodes.yaml"`。该文件用 `nodes` 代替 `inbounds`，每个节点复用上表字段。用户放在同一文件的 `user_sets.<集合名>.<用户名>` 下。

```yaml
nodes:
  private:
    protocol: vless
    listen: "0.0.0.0:30443"
    user_set: private_users
    security:
      type: tls
      certificate_file: "./certs/private.crt"
      private_key:
        file: "./certs/private.key"

user_sets:
  private_users:
    alice:
      uuid:
        env: MANUAL_ALICE_UUID
      speed_limit: "100Mbps"
      device_limit: 2
```

凭据字段由协议决定。用户可选填 `speed_limit` 和 `device_limit`，分别是带单位的速率上限与正整数设备上限。省略用户限额时使用节点的默认策略。手动节点默认直连，也可以使用主配置中的[路由](../routing.md)。

## 协议

- [SOCKS5](socks5.md)
- [VLESS](vless.md)
- [VMess](vmess.md)
- [Trojan](trojan.md)
- [AnyTLS](anytls.md)
- [Mieru](mieru.md)
- [Shadowsocks](shadowsocks.md)
- [Hysteria2](hysteria2.md)
- [TUIC](tuic.md)
