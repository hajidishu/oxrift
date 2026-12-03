# 推荐配置示例

服务端和客户端各有一组 `oxrift.yaml` 与 `config.yaml`。每组的两个文件放在同一目录。标有「替换」的是部署时需要填写的值，标有「可自定义」的名称改动后要同步更新引用。字段详情见[配置参考](configuration.md)。

## 服务端

这套配置部署一个 VLESS + TCP + TLS 节点。客户端通过一个 TCP 端口代理 TCP 和 UDP。准备好指向服务器的域名、受信任的 PEM 证书链和私钥，并放行节点的 TCP 端口。每位用户使用独立生成的 UUID。

### 服务端 oxrift.yaml

```yaml
schema_version: 2

logging:
  level: info  # 可调整日志级别

config_files:
  server: "./config.yaml"  # “server”为可自定义的实例名，路径可修改
```

### 服务端 config.yaml

```yaml
inbounds:
  vless_edge:  # “vless_edge”为可自定义的入站名
    protocol: vless
    listen: "0.0.0.0:443"  # 可修改监听地址或端口，客户端和防火墙需同步
    user_set: edge_users  # 引用下方的用户集合
    transport: { type: raw }
    security:
      type: tls
      certificate_file: "./certs/fullchain.pem"  # 替换为节点域名的 PEM 证书链路径
      private_key: { file: "./certs/privkey.pem" }  # 替换为对应私钥路径

user_sets:
  edge_users:  # “edge_users”为可自定义的用户集合名
    alice:  # “alice”为可自定义的用户名，可以继续添加用户
      uuid: "4b39503a-89ba-4e56-912b-99a97345983a"  # 替换为你生成的 UUID
      # speed_limit: "100Mbps"  # 可选，按用户限制转发速率
      # device_limit: 2  # 可选，限制同时在线的来源 IP 数

outbounds:
  direct: { protocol: direct }  # “direct”为可自定义的直连出站名
  block: { protocol: reject }  # “block”为可自定义的拒绝出站名

routing:
  resolve_destination: true  # 对域名也检查目标 IP，避免访问服务端内网
  rules:
    - match:
        ip_cidrs:  # 可补充服务器的其他内部网段
          - "0.0.0.0/8"
          - "10.0.0.0/8"
          - "100.64.0.0/10"
          - "127.0.0.0/8"
          - "169.254.0.0/16"
          - "172.16.0.0/12"
          - "192.168.0.0/16"
          - "198.18.0.0/15"
          - "224.0.0.0/4"
          - "240.0.0.0/4"
          - "::/128"
          - "::1/128"
          - "::ffff:0:0/96"
          - "fc00::/7"
          - "fe80::/10"
          - "ff00::/8"
      outbound: block
    - match:
        ip_cidrs: ["0.0.0.0/0", "::/0"]
      outbound: direct  # 直连检查通过的目标地址
  default_outbound: block  # DNS 失败或无可用地址时拒绝
```

服务器如有使用公网网段的内部服务，可把相应网段加进第一条拒绝规则。服务器可用 `uuidgen` 生成 UUID，免 root 进程可改用 `10443` 等非特权端口。用 [V2Node](panels/v2node.md) 托管时，在主配置中填写 `remote_configs`，监听和用户凭据由面板提供。

## 客户端

下面的客户端与上面的 VLESS 节点配对。它用 TUN 接管系统流量，同时保留本机 HTTP 和 SOCKS5 入口。已知境外域名走代理，已知国内域名和中国大陆 IP 走直连，其余走代理。分流按连接目标判断，同一个软件访问不同服务时可以走不同出站。

### 客户端 oxrift.yaml

```yaml
schema_version: 2

logging:
  level: info  # 可调整日志级别

config_files:
  client: "./config.yaml"  # “client”为可自定义的实例名，路径可修改

tun:
  enabled: true  # 使用仅 HTTP/SOCKS5 方案时改为 false，并关闭 config.yaml 的 fake_ip.enabled
  config: client  # 引用 config_files 内的实例
  inbound: local_tun  # 引用下方的 TUN 入站
  # wintun_dll: "./drivers/wintun.dll"  # 可选，指定 Windows DLL 路径
```

### 客户端 config.yaml

```yaml
inbounds:
  local_tun:  # “local_tun”为可自定义的入站名
    protocol: tun
    tun:
      device: Oxrift  # 可自定义的网卡名
      addresses: ["172.30.255.1/30", "fd7a:9d2c:1f00::1/126"]  # 与已有网段冲突时替换
      auto_route: true
      dns_mode: hijack  # 将 TUN 捕获的普通 DNS 查询交给 Oxrift
  local_http:  # “local_http”为可自定义的入站名
    protocol: http
    listen: "127.0.0.1:7890"  # 可修改本机 HTTP 代理端口
  local_socks:  # “local_socks”为可自定义的入站名
    protocol: socks5
    listen: "127.0.0.1:1080"  # 可修改本机 SOCKS5 代理端口

outbounds:
  proxy:  # “proxy”为可自定义的出站名，供 DNS 和路由引用
    name: "我的代理节点"  # 可自定义的显示名称
    protocol: vless
    server: "proxy.example.net"  # 替换为 VLESS 节点的实际域名或 IP
    port: 443  # 与服务端监听端口一致
    uuid: "4b39503a-89ba-4e56-912b-99a97345983a"  # 替换为服务端为你分配的 UUID
    packet_encoding: xudp  # 服务端需支持 XUDP
    transport: { type: raw }
    security:
      type: tls
      server_name: "proxy.example.net"  # 替换为 TLS 证书覆盖的域名
  direct: { protocol: direct }  # “direct”为可自定义的直连出站名

geodata:
  geosite:
    url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat"
    # 改用本地文件时，将 url 一行替换为 file: "./geosite.dat"
  geoip:
    url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat"
    # 改用本地文件时，将 url 一行替换为 file: "./geoip.dat"

dns:
  default_nameserver: overseas
  direct_nameserver: [alidns, dnspod]
  proxy_server_nameserver: [alidns, dnspod]  # 解析节点域名时直连 DNS
  bootstrap_nameserver: ["udp://223.5.5.5:53", "udp://119.29.29.29:53"]
  nameserver:
    local: system  # “local”为可自定义的系统 DNS 名
    alidns: "https://dns.alidns.com/dns-query"  # “alidns”为可自定义的上游名
    dnspod: "https://doh.pub/dns-query"  # “dnspod”为可自定义的上游名
    overseas:  # “overseas”为可自定义的上游名
      address: "https://1.1.1.1/dns-query"
      via: proxy  # 引用 outbounds 下的代理出站
  rules:
    - domain_suffixes: ["local", "lan", "home.arpa"]
      nameserver: local
    - geosite: ["geolocation-!cn"]
      nameserver: overseas
    - geosite: ["cn"]
      nameserver: [alidns, dnspod]
  fake_ip:
    enabled: true  # 关闭 TUN 时也改为 false
    ipv4_range: "198.18.0.0/16"  # 与已有网段冲突时替换
    ipv6_range: "fd7a:9d2c:2f00::/96"  # 与已有网段冲突时替换
    exclude:
      domain_suffixes: ["local", "lan", "home.arpa"]  # 可添加需要真实 IP 的内网域名

routing:
  resolve_destination: true  # 只在目标 IP 规则需要时解析域名
  rules:
    - match: { domain_suffixes: ["local", "lan", "home.arpa"] }
      outbound: direct
    - match: { geosite: ["geolocation-!cn"] }  # 包括 Google、YouTube 等境外服务
      outbound: proxy
    - match: { geosite: ["cn"] }
      outbound: direct
    - match: { geoip: ["private", "cn"] }  # 内网地址和中国大陆地址
      outbound: direct
  default_outbound: proxy
```

- Windows 启用 TUN 需要管理员权限和匹配架构的 `wintun.dll`。Linux 需要 TUN 网卡管理权限、`iproute2` 和 `systemd-resolved`。可按 [TUN 入站](inbounds/tun.md)切换为手动代理入口。
- Geo 数据在首次启动时下载。如果本机无法访问下载源，先从 [MetaCubeX 数据发布页](https://github.com/MetaCubeX/meta-rules-dat/releases)取得两份 `.dat`，再把 `url` 换成示例里的 `file`。
- 本地 HTTP/SOCKS5 软件可分别连接 `127.0.0.1:7890` 或 `127.0.0.1:1080`。希望由 Oxrift 处理 SOCKS5 的目标域名时，应用选择在代理端解析域名，例如 curl 使用 `socks5h://127.0.0.1:1080`。

## 检查与启动

在保存文件的目录运行以下命令。`check` 会校验配置和证书文件等依赖。实际监听端口、TUN 权限和节点连通性在启动及连接时检查。

```sh
oxrift check --config oxrift.yaml
oxrift run --config oxrift.yaml
```
