# DNS

在 `client.yaml` 或 `server.yaml` 中配置 `dns`，可以选择 Oxrift 自己发起查询时使用的 DNS 上游。省略 `dns` 时使用系统解析器。

```yaml
dns:
  default_nameserver: public
  nameserver:
    public: "https://dns.example.net/dns-query"
    office: "udp://192.0.2.53:53"
  bootstrap_nameserver:
    - "udp://192.0.2.53:53"
  hosts:
    build.office.example.org: ["192.0.2.10"]
  rules:
    - domain_suffixes: ["office.example.org"]
      nameserver: office
```

把示例地址换成实际的 DNS 服务地址。`public` 和 `office` 是自定义名称。其他字段通过这些名称引用上游，修改名称时也要更新对应的引用。

## 字段

| 字段 | 说明 |
| --- | --- |
| `nameserver` | 必填。定义具名 DNS 上游。值可以是地址字符串，也可以是含 `address` 和可选 `via` 的对象。 |
| `default_nameserver` | 必填。引用 `nameserver` 中的名称，供未命中规则的普通查询使用。 |
| `proxy_server_nameserver` | 可选。解析代理节点自身的地址。引用一个直连上游，省略时使用系统解析器。 |
| `direct_nameserver` | 可选。直连目标未命中 DNS 规则时使用的上游，默认继承 `default_nameserver`。 |
| `bootstrap_nameserver` | 可选。解析 DNS 上游自身的域名。填写以 IP 为主机的 `udp://` 或 `tcp://` 地址列表，按顺序尝试。省略时使用系统解析器。 |
| `hosts` | 可选。按完整域名指定一个或多个 IPv4 或 IPv6 地址。也可用于代理节点和 DNS 上游的域名。 |
| `rules` | 可选。普通查询从上到下匹配，使用第一条命中规则的 `nameserver`。支持 `domains`、`domain_suffixes`、`domain_keywords`、`domain_wildcards` 和 `domain_regexes`，写法见[路由匹配条件](routing.md#匹配条件)。 |
| `cache.max_entries` | 当前 DNS 配置的缓存上限，默认 `4096`，最大 `65536`。填 `0` 可关闭 Oxrift 缓存。同一个上游的 A 和 AAAA 各占一条，按 DNS 响应的 TTL 过期，最长保留一天。 |

## 上游地址

| 地址格式 | 用途 |
| --- | --- |
| `system` | 使用操作系统的解析器。可以写成 `os_dns: system`，其中 `os_dns` 是自定义名称。 |
| `udp://192.0.2.53` | UDP DNS，默认端口 `53`。收到截断响应时通过 TCP 重试。 |
| `tcp://192.0.2.53` | TCP DNS，默认端口 `53`。 |
| `tls://dot.example.net` | DoT，默认端口 `853`。 |
| `https://dns.example.net/dns-query` | DoH，默认端口 `443`，填写完整查询路径。 |

DoT 和 DoH 使用配置中的主机名或 IP 验证证书。需要通过代理查询时，在上游地址下写 `via`，引用同一主配置里的出站名称。

```yaml
dns:
  default_nameserver: public
  nameserver:
    public:
      address: "https://dns.example.net/dns-query"
      via: upstream_proxy
```

示例中的 `upstream_proxy` 需要在 `outbounds` 中定义。省略 `via` 时直接连接 DNS 上游。解析该代理节点地址时，使用 `proxy_server_nameserver` 或系统解析器。

## 什么时候解析

- **直连目标**依次检查 `hosts`、首条命中的 DNS 规则和 `direct_nameserver`。客户端执行直连时用客户端配置，服务端执行直连时用服务端配置。
- **代理节点地址**先查 `hosts`，再使用 `proxy_server_nameserver`。代理请求携带的目标域名由下一跳继续处理。
- **V2Node 托管节点**优先使用[面板策略的 DNS](panels/v2node.md#dns)。没有面板 DNS 的节点与手动节点共用 `server.yaml` 的 DNS 和缓存。
