# VMess 入站

在代理配置文件的 `inbounds` 下配置。

```yaml
inbounds:
  vmess_edge:  # “vmess_edge”为可自定义的入站名
    protocol: vmess
    listen: "0.0.0.0:443"
    user_set: vmess_users  # 引用下方同名用户集合
    transport: { type: raw }
    security:
      type: tls
      certificate_file: "./certs/edge.crt"
      private_key:
        file: "./certs/edge.key"
    multiplex:
      enabled: true

user_sets:
  vmess_users:  # “vmess_users”为可自定义的用户集合名
    alice:  # “alice”为可自定义的用户名
      uuid: "6150df68-2534-47d9-b580-cbda8cf744c3"
```

`user_set` 必填。每个用户填写唯一的 `uuid`。客户端使用 VMess AEAD，部分客户端的配置项为 `alterId: 0` 或 `alter_id: 0`。

使用 Xray 客户端时，从 `experiments` 移除 `AuthenticatedLength`。

| 字段 | 配置文档 |
| --- | --- |
| `transport` | 示例使用 [RAW](../transports/raw.md)，可选类型见[传输配置](../transports/README.md)。 |
| `security` | 示例使用 [TLS 入站](../security/tls.md#入站)。 |
| `multiplex` | 可选，见 [sing-mux 入站设置](../multiplex.md#服务端)。 |

支持 TCP、VMess 原生 UDP 和 XUDP 入站。使用 [V2Node](../panels/v2node.md) 托管时，UUID 由面板下发。

填写 `udp_over_tcp: true` 可启用 [UDP over TCP](../udp-over-tcp.md)。
