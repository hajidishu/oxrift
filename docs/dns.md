# DNS

在代理配置文件的 `dns` 中选择 Oxrift 发起查询时使用的上游。省略 `dns` 时使用系统解析器。

```yaml
dns:
  default_nameserver: [public, public_doq]  # 并发查询下面定义的两个上游
  direct_nameserver: public  # 直连目标的默认 DNS 上游
  proxy_server_nameserver: os  # 引用下面定义的 os
  nameserver:
    os: system  # “os”为可自定义的上游名，改名时同步更新引用
    public: "https://dns.example.net/dns-query"  # “public”为可自定义的上游名
    public_h3: "h3://dns.example.net/dns-query"  # “public_h3”为可自定义的上游名
    public_doq: "quic://dns.example.net"  # “public_doq”为可自定义的上游名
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

把示例地址换成实际的 DNS 服务地址。`nameserver` 下的上游名可以自定，在同一份配置中须唯一。改名时，同步更新 `default_nameserver`、`fallback_nameserver`、`direct_nameserver`、`proxy_server_nameserver` 和 DNS 规则里的相关引用。

## 字段

| 字段 | 说明 |
| --- | --- |
| `nameserver` | 必填。定义具名 DNS 上游，可填[地址字符串或带 `via` 的对象](#上游地址)。 |
| `default_nameserver` | 必填。填写一个上游名或一组上游名，供未命中规则的普通查询使用。 |
| `fallback_nameserver` | 可选。填写一个或一组备用上游名，和 `fallback_filter` 一起使用。备用组须与默认组不同。 |
| `fallback_filter` | 可选。[按默认 DNS 应答的 IP 触发备用查询](#根据应答切换上游)。 |
| `proxy_server_nameserver` | 可选。填写一个或多个直连上游名，供解析代理节点自身的地址。省略时使用系统解析器。 |
| `direct_nameserver` | 可选。填写直连目标未命中 DNS 规则时使用的上游名称或列表，默认继承 `default_nameserver`。 |
| `bootstrap_nameserver` | 可选。解析 DNS 上游自身的域名。填写以 IP 为主机的 `udp://` 或 `tcp://` 地址列表，最多 8 个，并发查询。省略时使用系统解析器。 |
| `hosts` | 可选。按完整域名指定一个或多个 IPv4 或 IPv6 地址。也可用于代理节点和 DNS 上游的域名。 |
| `rules` | 可选。普通查询从上到下匹配，使用第一条命中规则的 `nameserver`，可填一个上游名或一组上游名。支持 `domains`、`domain_suffixes`、`domain_keywords`、`domain_wildcards` 和 `domain_regexes`，还可引用 `geosite` 和 `rule_set`，见 [DNS 规则](#dns-规则)。 |
| `fake_ip` | 可选。为 [TUN 下的应用查询](#tun-dns-和-fake-ip) 分配临时地址。 |
| `cache.max_entries` | 当前 DNS 配置的缓存上限，默认 `4096`，最大 `65536`。填 `0` 可关闭 Oxrift 缓存。同一组上游的 A 和 AAAA 各占一条，按 DNS 响应的 TTL 过期，最长保留一天。 |

## 并发查询

上游列表可填 1 到 8 个不同的名称。一次查询会并发发给这组上游，采用第一个包含所请求记录的有效应答。A 和 AAAA 独立选结果，可能来自不同上游。先收到域名不存在或没有该类型记录的应答时，会等其他上游完成或超时，再使用已有的有效否定应答。所有上游都失败时，应用收到 `SERVFAIL`。

同组上游都可能看到查询的域名。内网域名可用单独的 DNS 规则指定内网上游。命中规则后，查询只会发送到该规则配置的上游。

## 根据应答切换上游

```yaml
dns:
  default_nameserver: primary  # 引用下面定义的 primary
  fallback_nameserver: backup  # 引用下面定义的 backup
  fallback_filter:
    ip_cidrs: ["127.0.0.0/8", "::1/128"]
    # geoip: ["private"]  # 可选，引用 geodata.geoip 的分类名
  nameserver:
    primary: "udp://192.0.2.53:53"  # “primary”为可自定义的上游名
    backup: "https://dns.example.net/dns-query"  # “backup”为可自定义的上游名
```

默认上游返回的 A 或 AAAA 记录中，只要有一个地址命中 `ip_cidrs` 或 `geoip`，Oxrift 就会用备用上游重新查询同一个域名和记录类型，并采用整份备用应答。上例中，`127.0.0.1` 会命中 `127.0.0.0/8`。`ip_cidrs` 可以填写单个 IP 或 CIDR。使用 `geoip` 时，需要配置 [GeoIP 数据源](geodata.md)。

备用查询只在命中条件后发起。多个备用上游按[并发查询](#并发查询)处理。若备用查询失败，TUN DNS 返回 `SERVFAIL`，内部地址解析把该类型视为失败。A 和 AAAA 分别判断，另一种类型的有效地址仍可使用。

此策略用于选中 `default_nameserver` 的查询。直连目标在省略 `direct_nameserver` 时继承这套策略。命中 `hosts` 或 DNS 规则时，优先使用对应的配置。

## 上游地址

| 地址格式 | 用途 |
| --- | --- |
| `system` | 使用操作系统的解析器。可以写成 `os_dns: system`，其中 `os_dns` 是自定义名称。 |
| `udp://192.0.2.53` | UDP DNS，默认端口 `53`。收到截断响应时通过 TCP 重试。 |
| `tcp://192.0.2.53` | TCP DNS，默认端口 `53`。 |
| `tls://dot.example.net` | DoT，默认端口 `853`。 |
| `https://dns.example.net/dns-query` | DoH，走 HTTP/2 或 HTTP/1.1，默认端口 `443/TCP`，填写完整查询路径。 |
| `h3://dns.example.net/dns-query` | DoH3，走 HTTP/3，默认端口 `443/UDP`，填写完整查询路径。 |
| `quic://dns.example.net` | DoQ，默认端口 `853/UDP`，填写主机名或 IP 和可选端口。 |

DoT、DoH、DoH3 和 DoQ 使用配置中的主机名或 IP 验证证书。DoH3 和 DoQ 固定使用所选协议，遇到 UDP 被阻断时会查询失败。需要通过代理查询时，在上游地址下写 `via`，引用同一份配置中的出站或[出站组](outbound-groups.md) ID。

```yaml
outbounds:
  upstream_proxy:  # “upstream_proxy”为可自定义的出站键
    protocol: socks5
    server: "127.0.0.1"
    port: 1081

outbound_groups:
  resolver_path:  # 自定义组 ID
    type: select
    members: [upstream_proxy]

dns:
  default_nameserver: public
  nameserver:
    public:  # “public”为可自定义的上游名
      address: "h3://dns.example.net/dns-query"
      via: resolver_path  # 也可直接填写 upstream_proxy
```

示例中的 `via` 引用上面定义的 [SOCKS5 出站](outbounds/socks5.md)。省略 `via` 时直接连接 DNS 上游。解析该代理节点地址时，使用 `proxy_server_nameserver` 或系统解析器。[HTTP CONNECT 出站](outbounds/http.md)可作为 TCP、DoT 和 DoH 上游的 `via`。

| 上游对象字段 | 说明 |
| --- | --- |
| `address` | 必填，填写上表列出的 DNS 地址。 |
| `via` | 可选，引用同一份配置的[出站键](outbounds/README.md)或[组 ID](outbound-groups.md)。DoH3 和 DoQ 要求出站支持 UDP 转发。 |

## DNS 规则

```yaml
dns:
  default_nameserver: os
  nameserver:
    os: system  # “os”为可自定义的上游名
    office: "udp://192.0.2.53"  # “office”为可自定义的上游名
  rules:
    - rule_set: [work_sites]  # 引用 rule_providers 中的 work_sites
      nameserver: office
    - geosite: ["cn"]  # 引用 geodata.geosite 数据库中的分类
      nameserver: os
```

`geosite` 中填 [GeoSite 分类](geodata.md)，支持 `google@ads` 这类属性筛选。配置[多个数据库](geodata.md#多个数据库)时，DNS 规则和 Fake-IP 排除可写 `meta:google@ads`，应答过滤和备用解析的 `geoip` 可写 `office:internal`。`rule_set` 中填 [规则提供者名称](rule-providers.md)，条件来自该配置实例加载的域名集合。每个列表只需命中一项，同一条规则的多个字段都要满足。域名字段的写法见[路由匹配条件](routing.md#匹配条件)。

## 什么时候解析

- **直连目标**依次检查 `hosts`、首条命中的 DNS 规则和 `direct_nameserver`。每条连接使用所属配置来源的 DNS。
- **代理节点地址**先查 `hosts`，再使用 `proxy_server_nameserver`。VLESS、Shadowsocks 和 SOCKS5 等代理出站把目标域名交给下一跳解析。开启[按目标 IP 选路](routing.md#解析域名后按-ip-选路)时，本轮解析出的地址用于选路和直连。
- **V2Node 托管节点**使用[面板策略的 DNS](panels/v2node.md#dns)。省略时使用系统解析器。不同节点和本地配置的 DNS 缓存独立。

## TUN DNS 和 Fake-IP

[TUN 入站](inbounds/tun.md)使用 `dns_mode: native` 时，系统将 TUN 地址用作 DNS。`dns_mode: hijack` 还会接管进入该 TUN、发往任意目标地址的 UDP 和 TCP 53 端口查询。例如，应用向 `8.8.8.8:53` 查询时，Oxrift 通过当前配置的内置 DNS 解析，并以 `8.8.8.8:53` 为来源返回结果。配置了相应地址族的 TUN 可以处理 IPv4 和 IPv6 查询。

Oxrift 按 `hosts`、`rules` 和 `default_nameserver` 回答。`system` 使用启用 TUN 前记录的上游。劫持只处理进入 TUN 的明文 DNS。路由排除的流量会绕过 TUN。应用自行发送的 DoH、DoT 或 DoQ 仍按普通流量分流。

开启 Fake-IP 后，应用查询时获得一个临时地址。它连接临时地址时，Oxrift 找回域名，再应用路由规则。比如 `domain_suffixes: ["example.org"]` 可以匹配通过 Fake-IP 接入的 `www.example.org`。

```yaml
dns:
  default_nameserver: os  # 引用下面的 os
  nameserver:
    os: system  # “os”为可自定义的上游名
  fake_ip:
    enabled: true
    ipv4_range: "198.18.0.0/16"
    ipv6_range: "fd7a:9d2c:2f00::/96"
    ttl: "60s"
    max_entries: 4096
    exclude:
      domain_suffixes: ["office.example.org", "local"]
```

| 字段 | 说明 |
| --- | --- |
| `enabled` | 默认 `false`。启用时所选 TUN 需配置 `auto_route: true`，并将 `dns_mode` 设为 `native` 或 `hijack`。 |
| `ipv4_range` | A 查询的临时地址池，选用 `198.18.0.0/15` 内的空闲网段。 |
| `ipv6_range` | AAAA 查询的临时地址池，选用 `fd00::/8` 内的空闲网段。 |
| `ttl` | 应用缓存临时地址的时长，默认 `"60s"`。可填 1 到 600 秒。 |
| `max_entries` | 两个地址族合计的映射上限，默认 `4096`，范围 1 到 65536。 |
| `exclude` | 命中任一条件时返回真实地址。支持精确域名、后缀、关键词、通配符和正则，字段与 DNS 域名匹配字段相同。 |

至少填一个地址池。没配置地址池的地址族返回真实结果。每个地址池对应的地址族也要在 `tun.addresses` 中配置。不同配置实例使用互不重叠的地址池。

`hosts`、排除域名和声明需要 DNSSEC 数据的查询使用真实结果。应用自行发送 DoH 或使用已缓存的真实 IP 时，连接可按真实 IP 分流。映射保存在内存里，Oxrift 重启后，应用需要重新查询 DNS 以取得有效地址。

## ECS 和上游应答过滤

```yaml
dns:
  default_nameserver: [regional, public]
  nameserver:
    regional:  # “regional”为自定义名称
      address: "https://dns.example.net/dns-query"
      ecs: "203.0.113.0/24"  # 示例网段，使用时换成实际网段
      response_filter:
        ip_cidrs: ["127.0.0.0/8", "::1/128"]
        # geoip: [private]  # 需配置 GeoIP 数据库
    public: "tls://1.1.1.1"  # “public”为自定义名称
```

- `ecs` 可选。向这一台上游发送 EDNS Client Subnet，支持 IPv4、IPv6 CIDR，主机位会清零。默认不发送。上游可能根据网段选择 CDN 地址，也可能忽略它。网段会透露大致网络位置。
- `response_filter` 可选。应答或附加记录中的任一 A、AAAA 地址命中 `ip_cidrs` 或 `geoip` 时，放弃整份应答，继续等待同组其他上游。被过滤的结果不会写入缓存。全组都失败时解析失败。需要用另一组重新查询时使用 `fallback_filter`，它只检查通过上述过滤的默认组结果。
- 两个选项都不能用于 `system`。本地 hosts 记录不经过上游过滤。

## Fake-IP 排除规则集

```yaml
dns:
  fake_ip:
    exclude:
      geosite: [cn]
      rule_set: [office]  # 引用 rule_providers 下的自定义名称
      domain_suffixes: [home.arpa]
```

`exclude` 下任意域名条件、GeoSite 分类或规则集命中就返回真实地址。省略或留空表示不排除。规则集按域名匹配，引用方式见[规则提供者](rule-providers.md)。
