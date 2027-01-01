
# TUN 入站

TUN 把系统路由送进虚拟网卡的 IPv4 和 IPv6、TCP 和 UDP 流量交给 Oxrift。可以定义多个 TUN，主配置选择其中一个启用。

```yaml
# oxrift.yaml
schema_version: 2
config_files:
  personal: "./config.yaml"  # “personal”为可自定义的实例名
tun:
  enabled: true
  config: personal  # 引用 config_files 中的实例
  inbound: local_tun  # 引用该实例的 TUN 入站
  # wintun_dll: "./drivers/wintun.dll"  # 可选，Windows 的 DLL 文件路径
```

```yaml
# config.yaml
inbounds:
  local_tun:  # “local_tun”为可自定义的入站名
    protocol: tun
    tun:
      device: Oxrift  # 可自定义的网卡名
      addresses: ["172.30.255.1/30", "fd7a:9d2c:1f00::1/126"]
      mtu: 1500
      auto_route: true
      dns_mode: hijack
      route_exclude: ["192.168.1.0/24"]
```

## 字段

| 字段 | 说明 |
| --- | --- |
| `tun.enabled` | 主配置开关，默认 `false`。 |
| `tun.config` 和 `tun.inbound` | 启用时必填。选择本地实例和该实例里的 TUN 入站。 |
| `tun.wintun_dll` | 可选。Windows 的 Wintun DLL 路径。支持绝对路径，相对路径从 `oxrift.yaml` 所在目录算起。省略时加载 `oxrift.exe` 同目录的 `wintun.dll`。 |
| `protocol` | 填写 `tun`。 |
| `tun.device` | 必填。网卡名，最多 15 个字符，可用字母、数字、下划线、点和连字符。 |
| `tun.addresses` | 必填。每个地址族可填一个网卡 IP 加前缀。IPv4 前缀最长 /30，IPv6 最长 /126。根据实际网络选择空闲网段。 |
| `tun.mtu` | 默认 `1500`，范围 `1280` 到 `9000`。 |
| `tun.auto_route` | 默认 `false`，此时由用户配置路由。填 `true` 时自动设置已配置地址族的路由。 |
| `tun.route_exclude` | 可选，自动路由要绕过的 CIDR，走原系统路由。 |
| `tun.dns_mode` | 默认 `disabled`。填 `native` 时让系统使用 TUN 的 DNS。填 `hijack` 时还会接管进入 TUN 的 UDP 和 TCP 53 端口查询。两种模式均需 `auto_route: true`。见 [TUN DNS 和 Fake-IP](../dns.md#tun-dns-和-fake-ip)。 |

TUN 进入 [路由](../routing.md) 时可以用该入站名匹配。例如 `match: { inbounds: [local_tun], network: udp }`。原来的具体系统路由（如直连局域网网段）优先于自动接管的默认路由。在 Oxrift 路由中选直连时，连接仍经过 Oxrift，再由原有出口拨号。

## 运行

- Windows 需要以管理员权限启动，并使用适合架构的签名 [`wintun.dll`](https://www.wintun.net/)。填写 `tun.wintun_dll` 时，启动会检查指定的文件（留空就检查oxrift.exe所在目录下）。
- macOS 需要以管理员权限运行。填 `device: utun` 或沿用 `Oxrift` 由系统分配编号，也可指定空闲的 `utun5` 等名称。自动路由保留原默认网关，按排除网段拆分，最多添加 512 条路由。自动 DNS 使用临时系统解析器，进程退出后由系统清除。
- Linux 需要 `/dev/net/tun` 和网卡管理权限。自动路由使用 iproute2 的 `ip` 命令。`native` 需要系统使用 systemd-resolved，并提供 `resolvectl`。
- 切换入站后重启以应用配置。正常退出会撤回本次添加的系统路由和 DNS 设置。Oxrift 发起的面板同步与 Geo 数据下载走原有网络出口。
