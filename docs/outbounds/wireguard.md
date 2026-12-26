# WireGuard 出站

使用用户态 IP 栈，无需创建系统网卡。每个出站设置一个对端，按[路由](../routing.md)选择出站。

```yaml
outbounds:
  vpn:  # 自定义出站名，供 routing 引用
    protocol: wireguard
    server: "vpn.example.net"
    port: 51820
    wireguard:
      addresses: ["10.8.0.2/32", "fd00:8::2/128"]
      private_key: "替换为本机的 Base64 私钥"
      public_key: "替换为对端的 Base64 公钥"
      # pre_shared_key: "双方约定的 Base64 预共享密钥"
      allowed_ips: ["0.0.0.0/0", "::/0"]
      mtu: 1408
      persistent_keepalive: 25
      remote_nameserver: ["10.8.0.1"]
```

| 字段 | 说明 |
| --- | --- |
| `server`、`port` | 对端的公网地址或域名，UDP 端口默认 51820。 |
| `addresses` | 必填。分配给本机的隧道地址，使用 CIDR，每个地址族最多一个。 |
| `private_key`、`public_key` | 必填，本机私钥和对端公钥。密钥均为 32 字节的 Base64 编码。 |
| `pre_shared_key` | 可选，对端启用时填写相同的预共享密钥。 |
| `allowed_ips` | 允许通过隧道访问的目标网段及接收的来源网段，省略或空列表表示不限。 |
| `mtu` | 内层 IP 包上限，默认 1408，范围 1280–9000。 |
| `persistent_keepalive` | 保活间隔，单位秒，省略或填 0 关闭。隧道在首次使用时启动。 |
| `remote_nameserver` | 在隧道内解析目标域名的 DNS 地址，须在允许的网段内。默认使用 `1.1.1.1` 和 `2606:4700:4700::1111`。空列表表示使用本机系统解析。 |

`sendThrough` 选择连接对端的本机出口，建议固定源地址，避免同一 WireGuard 身份在多个出口之间切换。通用配置见[出站](README.md)。
