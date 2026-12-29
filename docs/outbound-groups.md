# 出站组

只想在 GUI 里切换节点时，配置 `routing.default_outbound` 即可。需要自动选节点、分摊连接或为某类流量单独选节点时，再添加 `outbound_groups`。

以下示例假设本机已有两个 SOCKS5 代理。请替换成实际可用的出站。

```yaml
outbounds:
  hk: { protocol: socks5, server: "127.0.0.1", port: 1081 }  # 自定义出站 ID
  jp: { protocol: socks5, server: "127.0.0.1", port: 1082 }  # 自定义出站 ID

outbound_groups:
  auto:  # 自定义组 ID
    name: 自动选择
    type: url-test
    members: [hk, jp]
    url: https://www.gstatic.com/generate_204
    interval: 300s
    timeout: 5s
    tolerance: 50
    lazy: true
  video:  # 自定义组 ID
    type: select
    members: [auto, hk, jp]
    default: auto

routing:
  default_outbound: auto
  interrupt_existing_connections: false
  rules:
    - match: { domain_suffixes: [youtube.com, googlevideo.com] }
      outbound: video
```

在 GUI 中把默认出站改为 `jp` 后，视频流量仍走 `video`。单独切换 `video` 的成员就能改变视频出口。

## 通用字段

| 字段 | 用法 |
| --- | --- |
| `name` | 可选显示名称。路由、DNS 和 GUI 命令使用组 ID。 |
| `type` | 必填，可选 `select`、`url-test`、`fallback`、`load-balance`。 |
| `members` | 必填的有序列表。引用同一份配置里的出站或组，至少一个成员，不能重复。 |

出站和组的 ID 不能重名。组最多嵌套 32 层，禁止循环引用。嵌套表示逐层选择，最终只通过一个出站建立连接。

## 手动选择

`select` 只使用指定成员。`default` 可选，省略时使用第一个成员。成员故障或不支持 UDP 时，请在 GUI 中切换成员。

## 自动选择和故障转移

`url-test` 选择延迟最低的可用成员。`tolerance` 仅用于该类型，默认 50 毫秒。新成员比当前成员快超过这个值时才切换。当前成员不可用时立即改选。

`fallback` 优先使用列表中靠前的可用成员。主节点恢复后，下轮检查通过就切回。

```yaml
outbound_groups:
  backup:  # 自定义组 ID，复用上例的 hk 和 jp
    type: fallback
    members: [hk, jp]
    interval: 60s
    lazy: false
```

## 负载均衡

```yaml
outbound_groups:
  pool:  # 自定义组 ID
    type: load-balance
    members: [hk, jp]
    strategy: consistent-hashing
```

| `strategy` | 分配方式 |
| --- | --- |
| `consistent-hashing` | 默认。按目标域名或 IP 做一致性哈希，尽量保持相同出口。 |
| `round-robin` | 按成员顺序轮流分配新连接。 |
| `sticky-sessions` | 同时按来源 IP 和目标域名或 IP 做一致性哈希。 |

负载均衡以 TCP 连接或 UDP 会话为单位。正常轮询和哈希分配不会断开已有连接。

## 健康检查

以下字段适用于三种自动组。手动组不配置这些字段。

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `url` | `https://www.gstatic.com/generate_204` | 通过成员发起 HTTP(S) GET，收到 200–399 视为可用。建议选择所有节点都能访问的小页面。 |
| `interval` | `300s` | 检查间隔，范围为 1 秒至 365 天。 |
| `timeout` | `5s` | 单次检查超时，最长 300 秒。 |
| `lazy` | `true` | 按需检查。首次使用触发检查，空闲期间暂停。设为 `false` 后启动即检查并定期执行。 |

首次结果返回前，未检测的成员按可用处理。自动组会跳过不支持 UDP 的成员。HTTP 检查只能反映 TCP 路径的可用性。没有可用成员时连接失败，不会自动直连。

[路由](routing.md)和 [DNS 上游的 via](dns.md#上游地址) 都可以引用组 ID。切换与状态查询见 [GUI 内核接口](gui.md#切换出站)。
