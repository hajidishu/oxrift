# 入站通用字段

在代理配置文件的 `inbounds` 下为每个监听入口取一个名称。名称可自定，在同一文件内须唯一。路由用这个名称匹配入站。

```yaml
inbounds:
  local:  # “local”为可自定义的入站名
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

## 用户集合

需要用户认证的入站通过 `user_set` 引用同一文件中的 `user_sets.<集合名>`。集合名和集合内的用户名可自定。改集合名时同步更新 `user_set` 引用。

```yaml
inbounds:
  private:  # “private”为可自定义的入站名
    protocol: vless
    listen: "0.0.0.0:30443"
    user_set: private_users  # 引用同一文件中的用户集合
    security:
      type: tls
      certificate_file: "./certs/private.crt"
      private_key:
        file: "./certs/private.key"

user_sets:
  private_users:  # “private_users”为可自定义的用户集合名
    alice:  # “alice”为可自定义的用户名
      uuid:
        env: MANUAL_ALICE_UUID
      speed_limit: "100Mbps"
      device_limit: 2
```

凭据字段由协议决定。用户可选填 `speed_limit` 和 `device_limit`，分别是带单位的速率上限和同时在线的不同来源 IP 数上限。入站使用本文件的[路由](../routing.md)，省略路由时默认直连。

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
