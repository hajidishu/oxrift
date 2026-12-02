# DNS

在代理配置文件的 `dns` 中选择 Oxrift 发起查询时使用的上游。省略 `dns` 时使用系统解析器。

```yaml
dns:
  default_nameserver: public  # 引用下面定义的 public
  direct_nameserver: public  # 直连目标的默认 DNS 上游
  proxy_server_nameserver: os  # 引用下面定义的 os
  nameserver:
    os: system  # “os”为可自定义的上游名，改名时同步更新引用
    public: "https://dns.example.net/dns-query"  # “public”为可自定义的上游名
    office: "udp://192.0.2.53:53"  # “office”为可自定义的上游名
  bootstrap_nameserver:
    - "udp://192.0.2.53:53"
  hosts:
    build.office.example.org: ["192.0.2.10"]  # 键填写要覆盖解析结果的完整域名
  rules:
    - domain_suffixes: ["office.example.org"]
      nameserver: office  # 引用上面定义的 office
  cache:
    max_entries: 4096
```

把示例地址换成实际的 DNS 服务地址。`nameserver` 下的上游名可以自定，在同一份配置中须唯一。改名时，同步更新 `default_nameserver`、`direct_nameserver`、`proxy_server_nameserver` 和 DNS 规则里的相关引用。

## 字段

| 字段 | 说明 |
| --- | --- |
| `nameserver` | 必填。定义具名 DNS 上游，可填[地址字符串或带 `via` 的对象](#上游地址)。 |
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

DoT 和 DoH 使用配置中的主机名或 IP 验证证书。需要通过代理查询时，在上游地址下写 `via`，引用同一份配置中 `outbounds` 下的键。

```yaml
outbounds:
  upstream_proxy:  # “upstream_proxy”为可自定义的出站键
    protocol: socks5
    server: "127.0.0.1"
    port: 1081

dns:
  default_nameserver: public
  nameserver:
    public:  # “public”为可自定义的上游名
      address: "https://dns.example.net/dns-query"
      via: upstream_proxy  # 引用 outbounds 下的同名出站
```

示例中的 `via` 引用上面定义的 [SOCKS5 出站](outbounds/socks5.md)。省略 `via` 时直接连接 DNS 上游。解析该代理节点地址时，使用 `proxy_server_nameserver` 或系统解析器。

| 上游对象字段 | 说明 |
| --- | --- |
| `address` | 必填，填写上表列出的 DNS 地址。 |
| `via` | 可选，引用同一份配置的[出站键](outbounds/README.md)。 |

## 什么时候解析

- **直连目标**依次检查 `hosts`、首条命中的 DNS 规则和 `direct_nameserver`。每条连接使用所属配置来源的 DNS。
- **代理节点地址**先查 `hosts`，再使用 `proxy_server_nameserver`。代理请求携带的目标域名由下一跳继续处理。
- **V2Node 托管节点**使用[面板策略的 DNS](panels/v2node.md#dns)。省略时使用系统解析器。不同节点和本地配置的 DNS 缓存独立。
