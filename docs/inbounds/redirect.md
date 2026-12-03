
# REDIRECT 入站

REDIRECT 接收 Linux 防火墙重定向的 TCP 连接。Oxrift 用重定向前的目标地址和端口选路。

```yaml
inbounds:
  lan_redirect:  # “lan_redirect”为可自定义的入站名
    protocol: redirect
    listen: "0.0.0.0:7892"
```

| 字段 | 说明 |
| --- | --- |
| `protocol` | 填 `redirect`，接收 Linux 防火墙重定向的 TCP。 |
| `listen` | 必填，填写监听地址和固定端口。IPv6 可另建入站，例如 `"[::]:7892"`。 |

启动 Oxrift 后，用 Linux 的 `nftables` 规则把选中的连接重定向到监听端口。

## Linux 防火墙示例

示例只接管网页 TCP 流量。把 `lan0` 换成实际的局域网接口名。Oxrift 的出站套接字使用 `0x40000000` 标记，出口规则应放行这类流量。

```text
table inet oxrift_redirect {
    chain lan {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "lan0" tcp dport { 80, 443 } redirect to :7892
    }
    chain local {
        type nat hook output priority dstnat; policy accept;
        meta mark & 0x40000000 != 0 return
        oifname "lo" return
        tcp dport { 80, 443 } redirect to :7892
    }
}
```

只接管本机时保留 `local` 链，只接管经过网关的局域网流量时保留 `lan` 链。根据已启用的监听地址族匹配 IPv4 或 IPv6。连接进入 Oxrift 后，按所选实例的 [路由规则](../routing.md) 处理。
