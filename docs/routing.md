# 路由

路由按列表顺序检查规则，首条命中即选定出站。所有规则都未命中时，使用 `default_outbound`。在代理配置文件中省略 `routing` 时默认直连。规则和默认出站都引用同一份配置中的出站 ID 或[出站组 ID](outbound-groups.md)。

```yaml
outbounds:
  direct:  # 键名“direct”可自定义，协议值 direct 表示直连
    protocol: direct
  block:  # “block”为可自定义的出站名
    protocol: reject

routing:
  rules:
    - match:
        domain_suffixes: ["ads.example.org"]
      outbound: block  # 引用 outbounds 下的 block
  default_outbound: direct  # 引用 outbounds 下的 direct
  interrupt_existing_connections: false
```

| 字段 | 说明 |
| --- | --- |
| `sniff` | 可选。[流量嗅探](sniff.md)设置，默认关闭。 |
| `resolve_destination` | 可选，默认 `false`。开启后可[解析域名并按目标 IP 选路](#解析域名后按-ip-选路)。 |
| `rules` | 可选，按顺序检查列表中的规则。 |
| `rules[].match` | 必填，填写下方[匹配条件](#匹配条件)。 |
| `rules[].outbound` | 必填，填写命中后使用的[出站键](outbounds/README.md)。 |
| `default_outbound` | 需要配置路由时必填。填写[出站 ID](outbounds/README.md) 或[组 ID](outbound-groups.md)。 |
| `interrupt_existing_connections` | 默认 `false`，切换仅影响新连接。设为 `true` 后，切换默认出站或组成员时关闭经过该路径的 TCP 连接和 UDP 会话。负载均衡正常分配不触发中断。 |

## 匹配条件

| `match` 字段 | 说明 |
| --- | --- |
| `domain_source` | 可选，默认 `auto`。`original` 只看原始目标域名，`sniffed` 只看嗅探域名，`sni` 只看 TLS 或 QUIC 握手中可见的 SNI，`http_host` 只看 HTTP 请求的主机名。用于同一层的域名条件、`geosite` 和 `rule_set`。指定来源没有域名时，该条件不匹配。 |
| `domains` | 精确域名列表。 |
| `domain_suffixes` | 域名后缀列表。比如 `example.org` 匹配该域名及其子域名。 |
| `domain_keywords` | 域名包含任一关键词即命中。 |
| `domain_wildcards` | 对整个域名匹配。`*` 对应零个或多个字符，`?` 对应一个字符。 |
| `domain_regexes` | Rust 正则表达式列表，默认忽略大小写。用 `^`、`$` 限定匹配范围。 |
| `ip_cidrs` | 目标 IPv4 或 IPv6 地址及 CIDR 列表。可匹配请求提供的 IP，或开启解析后匹配 DNS 返回的 IP。 |
| `source_ip_cidrs` | 连接到 Oxrift 的对端 IPv4 或 IPv6 地址及 CIDR 列表。 |
| `rule_set` | [规则提供者](rule-providers.md)的名称列表，匹配目标域名或 IP。 |
| `geosite` | [GeoSite 分类](geodata.md)，匹配目标域名。多个库用 `来源名:分类名`，例如 `meta:cn`。 |
| `geoip` | [GeoIP 分类](geodata.md)，按库中的分类匹配目标 IP，例如 `office:internal`，解析方式同 `ip_cidrs`。 |
| `source_geoip` | [GeoIP 分类](geodata.md)，匹配连接到 Oxrift 的对端 IP。 |
| `destination_ports` | 目标端口列表。支持单个端口和闭区间，例如 `[443, "5000-5010"]`。 |
| `source_ports` | 对端连接使用的源端口，写法同 `destination_ports`。 |
| `sniffed_protocols` | [流量嗅探](sniff.md)识别的协议列表，支持 `http`、`tls`、`quic`。 |
| `network` | 连接的网络类型。填 `tcp` 或 `udp`。 |
| `users` | 本地认证用户名列表，例如 `[alice, bob]`。使用 `user_set` 下的键名，WireGuard 使用 Peer 键名。 |
| `user_ids` | 面板用户的数字 ID 列表，例如 `[123, 456]`，只匹配当前面板实例的认证用户。 |
| `inbounds` | 引用同一份代理配置的[入站名称](inbounds/README.md)。 |

`domain_source: auto` 优先使用嗅探域名，缺失时使用原目标域名。握手带 ECH 扩展时优先保留原域名。`domain_source` 只控制当前层的域名条件，嵌套条件可以各自指定来源。拨号目标由 [`sniff.mode`](sniff.md#路由和实际目标) 控制。

同一列表命中任意一项即可。一条规则里的多个条件需同时命中。域名匹配忽略 ASCII 大小写和末尾的点。开启目标解析后，域名和目标 IP 可以同时参与一条规则。任一满足即可的规则可用 `or` 组合。

源地址和源端口取自 Oxrift 实际接收连接或数据报的地址。SOCKS5 UDP 使用数据报的来源，普通 VLESS UDP 和 XUDP 使用承载连接的来源，Hysteria2 和 TUIC UDP 使用该 UDP 会话建立时的 QUIC 对端地址。通过 NAT 或上游代理接入时，匹配的是 Oxrift 看到的对端地址。

## 解析域名后按 IP 选路

```yaml
routing:
  resolve_destination: true  # 需要目标 IP 时才解析域名
  rules:
    - match:
        geosite: ["geolocation-!cn"]  # GeoSite 数据库里的境外域名分类
      outbound: proxy  # 引用 outbounds 下自定义的 proxy 出站
    - match:
        geosite: ["cn"]  # GeoSite 数据库里的国内域名分类
      outbound: direct  # 引用 outbounds 下自定义的 direct 出站
    - match:
        geoip: ["cn"]  # GeoIP 数据库里的中国大陆地址分类
      outbound: direct
  default_outbound: proxy
```

- 按规则顺序判断。规则需要目标 IP 时才查询 DNS。请求已有真实 IP 时直接匹配。TUN 收到 Fake-IP 时先恢复域名。
- 解析使用当前配置的 `dns.hosts`、`dns.rules` 和 `default_nameserver`。使用默认上游时，`fallback_nameserver` 和 `fallback_filter` 照常生效。省略 `dns` 时使用系统解析器。`direct_nameserver` 用于选定直连后仍需解析域名的情况。
- DNS 返回多个 IP 时，用每个候选 IP 分别判断整条规则。第一条有候选 IP 命中的规则生效。直连 TCP 可以尝试这条规则命中的多个 IP，直连 UDP 使用首个命中的 IP。VLESS、Shadowsocks 和 SOCKS5 等代理出站继续传递原目标域名，由远端解析。远端解析出的 IP 可以和选路时的结果不同。
- 解析失败或没有可用地址时，依赖目标 IP 才能判断的规则会跳过。对目标 IP 条件使用 `not` 时同样需要可用的 IP。后续规则照常匹配，最后使用 `default_outbound`。

## 组合条件

`and` 的所有子条件都要命中，`or` 命中任一子条件即可，`not` 反转一个子条件。可嵌套使用，也可和其他字段写在同一个 `match` 中。

```yaml
routing:
  rules:
    - match:
        and:
          - network: tcp
            destination_ports: [25, "465-587"]
          - or:
              - domain_keywords: ["mail"]
              - ip_cidrs: ["192.0.2.0/24"]
        not:
          source_ip_cidrs: ["10.0.0.0/8"]
      outbound: block  # 引用 outbounds 下的 block
  default_outbound: direct  # 引用 outbounds 下的 direct
  interrupt_existing_connections: false
```

示例中的 `block` 和 `direct` 引用上面定义的出站。

每份本地代理配置独立填写 `outbounds` 和 `routing`。V2Node 托管节点的策略由各自面板下发。见 [V2Node 路由](panels/v2node.md#路由)。

UDP 规则可以选用支持 UDP 的代理出站。例如，Hysteria2 或 TUIC 入站可以把 UDP 转发到 Shadowsocks 或 SOCKS5 出站。QUIC 入站按数据报的目标选路，同一会话可转发到多个目标。路由选择 `reject` 时会丢弃数据报。

## 子规则和单条规则的 DNS

```yaml
routing:
  default_outbound: proxy
  sub_rules:
    web:  # “web”为自定义组名
      - match: { ip_version: 4, ip_cidrs: ["192.168.0.0/16"] }
        resolve_destination: true
        nameserver: office  # 引用 dns.nameserver 中自定义的 office
        outbound: direct
  rules:
    - match: { destination_ports: [80, 443] }
      sub_rule: web
```

每条规则选填 `outbound` 或 `sub_rule` 之一。父条件满足才检查组内规则，子规则均未命中就继续下一条主规则。组不能循环引用，含主规则最多 16 层。同一条路径上的所有目标 IP 条件必须由同一个地址满足。

在指定出站的规则上，`resolve_destination` 可覆盖全局开关。`nameserver` 指定本次路由解析使用的一个或多个上游，默认启用解析，不能同时关闭解析。仍优先使用 hosts。没有指定时沿用全局 DNS 策略。代理出站仍然传递域名。

## 地址族和 ASN

| match 字段 | 用法 |
| --- | --- |
| `ip_version` | 填 `4` 或 `6`，匹配目标地址族。域名需要开启路由解析。 |
| `asn` | 目标自治系统编号列表，例如 `[13335, 15169]`。 |
| `source_asn` | 来源自治系统编号列表，例如 `[4134]`。 |

使用 ASN 时在本地 `routing` 下加 `asn_file: "./GeoLite2-ASN.mmdb"`，路径相对代理配置文件。数据库须含 `autonomous_system_number` 字段。未收录的地址不会命中。

## 按认证用户分流

```yaml
routing:
  default_outbound: direct
  rules:
    - match: { inbounds: [office], users: [alice, bob] }
      outbound: proxy
    # 面板下发的路由可以改用数字 ID
    # - match: { user_ids: [123, 456] }
    #   outbound: proxy
```

同一层不能同时填 `users` 和 `user_ids`。名称来自本地账号配置，区分大小写。多个入站有同名用户时，可用 `inbounds` 限定来源。匿名连接不会命中这两个条件。

## 按本机程序和网络分流

```yaml
routing:
  default_outbound: proxy
  rules:
    - match: { process_names: ["steam.exe", "steamwebhelper.exe"] }
      outbound: direct
    - match: { network_types: [wifi], wifi_ssids: ["Office"] }
      outbound: direct
```

| match 字段 | 说明 |
| --- | --- |
| `process_names` | 本机可执行文件名列表，包含扩展名。 |
| `process_paths` | 完整路径列表。Windows 路径建议用单引号，例如 `'C:\Apps\steam.exe'`。 |
| `process_name_regexes`、`process_path_regexes` | 分别匹配文件名、路径的 Rust 正则列表，例如 `['^steam.*[.]exe$']`。 |
| `uids` | 本机套接字所属的数字 UID，例如 `[1000]`，适用于 Linux。 |
| `package_names` | Android 进程命令行中的包名，去掉 `:进程名` 后缀。需要系统允许读取进程和套接字信息。 |
| `interfaces` | 系统默认出口的接口名称列表，例如 `[eth0]` 或 `["Wi-Fi"]`。 |
| `network_types` | 默认出口类型，可填 `wifi`、`ethernet`、`cellular`、`other`。 |
| `wifi_ssids` | 当前 Wi-Fi 名称列表，区分大小写。 |

程序规则适用于本机发起的连接，例如 TUN 和回环代理。Windows 的程序名和路径默认忽略英文字母大小写。Linux 需要能读取对应的 `/proc` 信息。远端设备的应用名无法通过代理协议取得。权限不足或无法确定进程时，对应条件不命中。系统 UID 和面板用户 ID 是两种独立的条件。

网络信息按来源地址族查询，最多缓存两秒。Windows TUN 优先使用接管前的出口。Linux 读取默认路由，SSID 查询需要 `iwgetid`。Windows 的 WLAN 服务和系统位置权限可能限制 SSID 查询。网络条件只影响新建连接。
