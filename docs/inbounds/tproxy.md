
# TPROXY 入站

TPROXY 接收 Linux 防火墙交给代理的 TCP 或 UDP 流量，保留原目标 IP 和端口。

```yaml
inbounds:
  lan_tproxy:  # “lan_tproxy”为可自定义的入站名
    protocol: tproxy
    listen: "0.0.0.0:7893"
    tproxy:
      network: [tcp, udp]
```

| 字段 | 说明 |
| --- | --- |
| `protocol` | 填 `tproxy`，接收 Linux 透明代理流量。 |
| `listen` | 必填，填写监听地址和固定端口。IPv6 可另建入站，例如 `"[::]:7893"`。 |
| `tproxy.network` | 默认启用 TCP 和 UDP，也可只填 `[tcp]` 或 `[udp]`。 |

## Linux 策略路由

以具备网卡管理权限的用户启动 Oxrift，再添加防火墙和路由规则。下面示例使用策略标记 `0x1`、路由表 `100` 和优先级 `100`。根据系统已有设置选择空闲值。IPv4 和 IPv6 按需要配置。

```sh
ip -4 rule add priority 100 fwmark 0x1/0x1 lookup 100
ip -4 route add local 0.0.0.0/0 dev lo table 100
ip -6 rule add priority 100 fwmark 0x1/0x1 lookup 100
ip -6 route add local ::/0 dev lo table 100
```

## Linux 防火墙示例

示例把本机和局域网发往网页端口的流量送到 TPROXY。把 `lan0` 换成局域网接口名。只接管网关流量时保留 `capture` 链并删除匹配里的 `lo`。保留 `local` 链即可包含本机发起的连接。

```text
table inet oxrift_tproxy {
    chain capture {
        type filter hook prerouting priority mangle; policy accept;
        iifname { "lan0", "lo" } tcp dport { 80, 443 } tproxy to :7893 meta mark set 0x1 accept
        iifname { "lan0", "lo" } udp dport 443 tproxy to :7893 meta mark set 0x1 accept
    }
    chain local {
        type route hook output priority mangle; policy accept;
        meta mark & 0x40000000 != 0 return
        oifname "lo" return
        tcp dport { 80, 443 } meta mark set 0x1
        udp dport 443 meta mark set 0x1
    }
}
```

`0x40000000` 是 Oxrift 的 Linux 出口标记，TUN 自动路由也使用这一标记。它让 Oxrift 自己发起的 TCP 和 UDP 连接避开透明接管。收到的流量使用该本地实例的 [路由规则](../routing.md)，UDP 需要支持 UDP 的出站。
