# 完整配置示例

把以下两个文件放在同一目录。行内标注「可自定义」的是你可以取名的键。改名时，引用该名称的地方也要一起更新。其余字段按各专题的写法填写。

## `oxrift.yaml`

```yaml
schema_version: 2  # 配置格式版本

logging:
  level: info  # 日志级别

limits:
  max_connections: 65536  # 进程并发连接上限
  handshake_timeout: "5s"  # 入站握手超时
  connect_timeout: "5s"  # 出站连接超时
  idle_timeout: "5m"  # 连接空闲回收时间
  relay_buffer_budget: "128MiB"  # 转发缓冲总预算

relay:
  splice: false  # Linux 原始 TCP 零拷贝转发

config_files:
  personal: "./config.yaml"  # “personal”为可自定义的实例名
  # office: "./office.yaml"  # “office”为另一份配置的可自定义实例名

system_proxy:
  enabled: false  # 可选。Windows 上改为 true 后启用系统代理
  config: personal  # 引用 config_files 下的实例名
  inbound: local_http  # 引用下方的 HTTP 入站

tun:
  enabled: false  # 可选。设为 true 时启用下面选中的 TUN 入站
  config: personal  # 引用 config_files 下的实例名
  inbound: local_tun  # 引用下方的 TUN 入站
  # wintun_dll: "./drivers/wintun.dll"  # 可选，Windows 的 DLL 文件路径

remote_configs:
  airport_a:  # “airport_a”为可自定义的面板连接名
    interface: v2node  # 接口标识，使用 V2Node 接口时填写 v2node
    url: "https://panel-a.example.net"  # 面板基址
    token: AIRPORT_A_NODE_TOKEN  # 替换为实际的面板密钥
    node_ids: [12, 13]  # 填写该面板分配的节点 ID
    max_user_staleness: "30m"  # 用户同步中断后旧名单的可用时长

  airport_b:  # “airport_b”为可自定义的面板连接名
    interface: v2node
    url: "https://panel-b.example.net"
    token: AIRPORT_B_NODE_TOKEN  # 替换为此面板的实际密钥
    node_ids: [12]  # 不同面板可以使用相同的节点 ID
```

只加载本地配置时省略 `remote_configs`，只连接面板时省略 `config_files`。两项都省略时，进程记录一条 WARN 并继续运行。见[全局字段](configuration.md)和 [V2Node 接口](panels/v2node.md)。

## `config.yaml`

该文件名可以自定，修改时同步更新 `config_files` 中的路径。示例同时监听本地 HTTP、SOCKS5 和一个 VLESS 节点。

```yaml
inbounds:
  local_tun:  # “local_tun”为可自定义的入站名
    protocol: tun
    tun:
      device: Oxrift  # 可自定义的虚拟网卡名称
      addresses: ["172.30.255.1/30", "fd7a:9d2c:1f00::1/126"]
      auto_route: true  # 启用 TUN 后自动接管系统路由
      dns_mode: native  # 使用 TUN 提供的 DNS

  local_http:  # “local_http”为可自定义的入站名
    protocol: http
    listen: "127.0.0.1:7890"  # 浏览器或系统代理连接的地址

  local_socks:  # “local_socks”为可自定义的入站名
    protocol: socks5
    listen: "127.0.0.1:1080"  # 本地应用连接的地址

  personal_vless:  # “personal_vless”为可自定义的入站名
    protocol: vless
    listen: "0.0.0.0:30443"  # VLESS 节点监听地址
    user_set: personal_users  # 引用 user_sets 下的同名集合
    transport: { type: raw }  # TCP 传输
    security:
      type: tls
      certificate_file: "./certs/edge.crt"  # PEM 证书链
      private_key: { file: "./certs/edge.key" }  # PEM 私钥

user_sets:
  personal_users:  # “personal_users”为可自定义的用户集合名
    alice:  # “alice”为可自定义的用户名
      uuid: "4b39503a-89ba-4e56-912b-99a97345983a"  # 替换为用户的 UUID
      speed_limit: "100Mbps"  # 可选，用户限速
      device_limit: 2  # 可选，同时在线的不同来源 IP 数上限

outbounds:
  proxy:  # “proxy”为可自定义的出站键，供路由和 DNS 引用
    name: "香港 01 🇭🇰"  # 可选，图形客户端显示名称
    protocol: vless
    server: "upstream.example.net"  # 远程代理节点
    port: 443
    uuid: "5b39503a-89ba-4e56-912b-99a97345983a"  # 替换为远程节点分配的 UUID
    packet_encoding: xudp  # UDP 使用 XUDP
    transport: { type: raw }
    security:
      type: tls
      server_name: "upstream.example.net"  # TLS 校验名和 SNI
      fingerprint: chrome

  direct: { protocol: direct }  # 键名“direct”可自定义，协议值 direct 表示直连
  block: { protocol: reject }  # “block”为可自定义的出站名，reject 表示拒绝

dns:
  nameserver:
    os: system  # “os”为可自定义的上游名，改名时同步更新引用
    public: "https://dns.google/dns-query"  # “public”为可自定义的上游名
    backup: "https://cloudflare-dns.com/dns-query"  # “backup”为可自定义的上游名
  default_nameserver: public  # 引用上面定义的 public
  fallback_nameserver: backup  # 默认应答命中条件时用 backup 重查
  fallback_filter:
    ip_cidrs: ["127.0.0.0/8", "::1/128"]  # 命中任一地址范围就重查
  proxy_server_nameserver: os  # 用 os 解析远程代理节点的域名
  bootstrap_nameserver: ["udp://8.8.8.8:53"]  # 解析 DNS 上游自身的域名
  hosts:
    build.office.example.org: ["192.0.2.10"]  # 键填写要覆盖解析结果的完整域名
  rules:
    - domain_suffixes: ["office.example.org"]
      nameserver: os  # 命中时使用上面定义的 os
  cache:
    max_entries: 4096  # 本实例的 DNS 缓存条数上限
  fake_ip:
    enabled: false  # 打开后通过 TUN 为域名分配临时 IP
    ipv4_range: "198.18.0.0/16"
    ipv6_range: "fd7a:9d2c:2f00::/96"
    exclude: { domain_suffixes: ["office.example.org"] }  # 返回真实地址的域名

geodata:
  refresh_interval: "24h"  # 远程文件刷新间隔
  geosite:
    url: "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat"
  geoip:
    url: "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat"

# rule_providers:
#   work_sites:  # “work_sites”为可自定义的规则集名称
#     file: "./rules/work-sites.yaml"
#     format: native_yaml

routing:
  resolve_destination: true  # 需要目标 IP 才解析域名，默认 false
  rules:  # 从上往下匹配，首条命中生效
    - match:
        geosite: ["category-ads-all"]  # 分类名由数据库提供
      outbound: block  # 引用 outbounds 下的 block
    - match:
        inbounds: [personal_vless]  # 引用 inbounds 下的 personal_vless
      outbound: direct
    - match:
        or:
          - geosite: ["cn"]  # 中国站点域名
          - geoip: ["cn", "private"]  # 中国大陆或私有 IP，支持域名解析结果
      outbound: direct
  default_outbound: proxy  # 剩余流量使用 outbounds 下的 proxy
```

每份本地配置只引用本文件定义的入站、出站、用户集合和 DNS 上游。各面板也独立使用自己下发的配置。不同来源可以使用同名的出站或 DNS 上游，监听端口仍需避开实际冲突。

`protocol: direct`、`interface: v2node`、DNS 地址 `system` 等值由各字段定义。域名、UUID、端口和路径填写实际值，Geo 分类名从所用数据库里选取。

| 代理配置字段 | 配置文档 |
| --- | --- |
| `inbounds`、`user_sets` | [入站通用字段](inbounds/README.md) · [用户集合](inbounds/README.md#用户集合) |
| `outbounds` | [出站通用字段及各协议](outbounds/README.md) |
| `transport`、`security` | [传输配置](transports/README.md) · [安全设置](security/README.md) |
| `dns` | [DNS 上游与解析规则](dns.md) |
| `geodata` | [GeoSite 和 GeoIP 数据源](geodata.md) |
| `rule_providers` | [DNS 和路由共用的域名集合](rule-providers.md) |
| `routing` | [路由规则与默认出站](routing.md) |
