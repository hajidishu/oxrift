# VLESS 入站

以下片段放在代理配置文件中。见[入站通用字段](README.md)。

```yaml
inbounds:
  edge:  # “edge”为可自定义的入站名
    protocol: vless
    listen: "127.0.0.1:10443"
    user_set: edge_users  # 引用下方同名用户集合

user_sets:
  edge_users:  # “edge_users”为可自定义的用户集合名
    alice:  # “alice”为可自定义的用户名
      uuid:
        env: VLESS_ALICE_UUID
```

| 字段 | 说明 |
| --- | --- |
| `user_set` | 必填。引用本地用户集合。 |
| `decryption` | 可选。VLESS Encryption 配置字符串或秘密引用。省略或填 `none` 时关闭。 |
| `uuid` | 每个用户必填。填写 UUID 或秘密引用。 |
| `flow` | 用户可选字段。填写 `xtls-rprx-vision` 时，TCP 客户端须填写相同值。可以启用 `decryption`，也可以用 [RAW](../transports/raw.md) 搭配 [TLS 1.3](../security/tls.md) 或 [REALITY](../security/reality.md)。 |

[传输组合](../transports/README.md#vless-组合)按需选择。上面的最小片段省略了外层安全设置，[TLS 入站示例](../security/tls.md#入站)包含服务端证书字段。

UDP 请求可以使用原生数据报或 XUDP。两种方式都使用入站的用户认证和路由配置。

带 Global ID 的 XUDP 会话在承载断开后最多保留 30 秒，受空闲超时限制。已认证用户、来源 IP、目标和所选出站都相同时，新承载可以复用原来的 UDP 源端口。

VLESS Encryption 支持 `native`、`xorpub`、`random`，认证密钥可选 X25519、ML-KEM-768 或两者的组合。可用 Xray 的 `vlessenc` 生成参数。服务端填 `0s` 时只允许 1-RTT，填写带秒单位的正数或范围时允许客户端复用票据。请通过 `env` 或 `file` 引用服务端配置。
