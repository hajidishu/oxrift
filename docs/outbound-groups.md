# 出站组

> 功能设计草案，待实现。

出站组把多个出站组织成一个可供[路由](routing.md)引用的目标。

```yaml
outbound_groups:
  work_proxies:  # “work_proxies”为可自定义的出站组名
    strategy: ordered
    members:
      - outbound: office  # 引用已定义的出站名
      - provider: work  # 引用已定义的代理提供者名称
```

| 字段 | 说明 |
| --- | --- |
| `strategy` | 必填。填写 `ordered`，依次尝试成员。 |
| `members` | 必填。有序列表。每项填写一个 `outbound` 或 `provider`。 |
| `members[].outbound` | 引用 `outbounds` 中的出站。 |
| `members[].provider` | 引用[代理提供者](proxy-providers.md)，按订阅原有顺序尝试其中的出站。 |

连接建立或握手失败时尝试下一项。开始转发后，该连接继续使用已经选定的出站。
