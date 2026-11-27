# V2Node 接口

从支持 V2Node 接口的面板同步节点和用户。在 `server.yaml` 的 `v2node` 下为每个面板连接取一个名称。

```yaml
schema_version: 1
mode: server

v2node:
  airport_a:
    url: "https://panel-a.example.net"
    token:
      env: AIRPORT_A_NODE_TOKEN
    node_ids: [12, 13]

  airport_b:
    url: "https://panel-b.example.net"
    token:
      file: "./secrets/airport-b.token"
    node_ids: [12]

local_nodes_file: "./local-nodes.yaml"
```

| 字段 | 说明 |
| --- | --- |
| `url` | 必填。面板的 HTTPS 基础地址。 |
| `token` | 必填。节点通讯密钥，填写 `env` 或 `file` 引用。 |
| `node_ids` | 必填。分配给本机的节点 ID 列表。每项是正整数，同一个连接内的 ID 唯一。不同面板可以有相同的节点 ID。 |
| `max_user_staleness` | 可选。面板失联后，可使用上一次同步的用户列表接受新连接的时长，例如 `"30m"`。 |

面板提供监听地址、端口、协议、传输、安全设置、路由、用户、限额和同步周期。后台按节点独立同步并向原面板上报。配置刷新失败时继续使用当前监听。用户数据超过时限后，该节点暂停接受新连接。面板确认撤销用户后，该用户的已有连接会关闭。

VLESS Encryption 在面板的节点设置中启用。加密模式、票据有效期、服务端填充和私钥随节点配置下发。客户端使用面板订阅中的配对参数。

同时部署手动节点时填写 [`local_nodes_file`](../inbounds/README.md#手动节点)。纯面板部署可省略该项。
