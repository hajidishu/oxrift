# VMess 入站

在 `nodes.yaml` 中配置。

```yaml
nodes:
  vmess_edge:
    protocol: vmess
    listen: "0.0.0.0:443"
    user_set: vmess_users
    security:
      type: tls
      certificate_file: "./certs/edge.crt"
      private_key:
        file: "./certs/edge.key"

user_sets:
  vmess_users:
    alice:
      uuid: "6150df68-2534-47d9-b580-cbda8cf744c3"
```

`user_set` 必填。每个用户填写唯一的 `uuid`，也可通过 `env` 或 `file` 引用。客户端使用 VMess AEAD，部分客户端的配置项为 `alterId: 0` 或 `alter_id: 0`。

支持 TCP、VMess 原生 UDP 和 XUDP 入站。外层传输可以按 [传输配置](../transports/README.md) 设置。使用 [V2Node](../panels/v2node.md) 托管时，UUID 由面板下发。
