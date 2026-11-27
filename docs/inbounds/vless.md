# VLESS 入站

以下片段放在[手动节点文件](README.md#手动节点)中。

```yaml
nodes:
  edge:
    protocol: vless
    listen: "127.0.0.1:10443"
    user_set: edge_users

user_sets:
  edge_users:
    alice:
      uuid:
        env: VLESS_ALICE_UUID
```

| 字段 | 说明 |
| --- | --- |
| `user_set` | 必填。引用本地用户集合。 |
| `decryption` | 可选。VLESS Encryption 配置字符串或秘密引用。省略或填 `none` 时关闭。 |
| `uuid` | 每个用户必填。填写 UUID 或秘密引用。 |
| `flow` | 用户可选字段。使用 Vision 时填写 `xtls-rprx-vision`，并选择 [RAW](../transports/raw.md) 加 [TLS](../security/tls.md) 或 [REALITY](../security/reality.md)。普通 VLESS 可省略。 |

[传输组合](../transports/README.md#vless-组合)按需选择。上面的最小片段省略了外层安全设置，[TLS 入站示例](../security/tls.md#入站)包含服务端证书字段。

UDP 请求可以使用原生数据报或 XUDP。两种方式都使用入站的用户认证和路由配置。

VLESS Encryption 首阶段支持单个 X25519 认证密钥，使用 `mlkem768x25519plus.native.0s.…`。可用 Xray 的 `vlessenc` 生成参数，服务端采用 `0s`，客户端采用 `1rtt`。请通过 `env` 或 `file` 引用服务端配置。
