# 路由

路由按列表顺序检查规则，首条命中即选定出站。所有规则都未命中时，使用 `default_outbound`。

```yaml
routing:
  rules:
    - match:
        domain_suffixes: ["example.org"]
      outbound: direct
    - match:
        rule_set: work_sites
      outbound: work_proxies
  default_outbound: direct
```

| 字段 | 说明 |
| --- | --- |
| `rules` | 可选。每条规则包含 `match` 和 `outbound`。 |
| `default_outbound` | 配置 `routing` 时必填。与规则的 `outbound` 一样，引用一个[出站](outbounds/README.md)或[出站组](outbound-groups.md)。 |

## 匹配条件

| `match` 字段 | 说明 |
| --- | --- |
| `domains` | 目标域名全名列表。 |
| `domain_suffixes` | 域名后缀列表。`example.org` 匹配该域名及其子域名。 |
| `ip_cidrs` | 目标 IPv4 或 IPv6 网段列表。目标地址为 IP 时使用。 |
| `network` | 目标连接的网络类型，填写 `tcp` 或 `udp`。 |
| `inbounds` | 客户端入站或手动节点的名称列表。 |
| `rule_set` | 引用[规则提供者](rule-providers.md)。 |

同一列表中任选一项命中即可。一条规则中的多个字段需要同时命中。

客户端需要配置 `routing`。手动节点省略时默认直连。面板节点使用面板下发的节点路由。
