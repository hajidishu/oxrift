# 路由

路由按列表顺序检查规则，首条命中即选定出站。所有规则都未命中时，使用 `default_outbound`。规则和默认出站都引用 `outbounds` 中的名称。

```yaml
outbounds:
  direct:
    protocol: direct
  block:
    protocol: reject

routing:
  rules:
    - match:
        domain_suffixes: ["ads.example.org"]
      outbound: block
  default_outbound: direct
```

| 字段 | 说明 |
| --- | --- |
| `rules` | 可选。每条规则填写 `match` 和 `outbound`。 |
| `default_outbound` | 需要配置路由时必填。填入[出站](outbounds/README.md)名称。 |

## 匹配条件

| `match` 字段 | 说明 |
| --- | --- |
| `domains` | 精确域名列表。 |
| `domain_suffixes` | 域名后缀列表。比如 `example.org` 匹配该域名及其子域名。 |
| `ip_cidrs` | IPv4 或 IPv6 网段列表。当前只对请求中直接提供的 IP 匹配。 |
| `network` | 连接的网络类型。填 `tcp` 或 `udp`。 |
| `inbounds` | 本地配置中的入站或手动节点名称列表。 |

同一列表命中任意一项即可。一条规则里的多个条件需同时命中。域名和网段规则作用于不同的地址类型，分别写规则。

客户端和手动服务端节点在主配置写 `outbounds` 和 `routing`。客户端需要配置路由，手动节点省略时默认直连。V2Node 托管节点在面板上配置。[V2Node 路由](panels/v2node.md#路由)

SOCKS5 UDP 和 VLESS XUDP 可以选用代理出站。普通 VLESS UDP、手动 Shadowsocks 入站 UDP、Hysteria2 和 TUIC 入站 UDP 支持直连和拒绝。
