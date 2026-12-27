# WireGuard 入站

监听一个 UDP 端口，按公钥识别客户端。隧道内的 TCP 和 UDP 连接交给当前配置的[路由](../routing.md)，无需创建系统网卡或配置 NAT。

```yaml
inbounds:
  vpn:  # 自定义入站名
    protocol: wireguard
    listen: "0.0.0.0:51820"
    wireguard:
      private_key: "替换为服务端的 Base64 私钥"
      addresses: ["10.8.0.1/24", "fd00:8::1/64"]
      mtu: 1408
      peers:
        laptop:  # 自定义设备名，每个设备使用独立密钥
          public_key: "替换为笔记本的 Base64 公钥"
          allowed_ips: ["10.8.0.2/32", "fd00:8::2/128"]
          # pre_shared_key: "双方约定的 Base64 预共享密钥"
          # speed_limit: "100Mbps"
          # persistent_keepalive: 25
        phone:  # 自定义设备名
          public_key: "替换为手机的 Base64 公钥"
          allowed_ips: ["10.8.0.3/32"]
```

| 字段 | 说明 |
| --- | --- |
| `listen` | 必填。服务端监听地址和 UDP 端口。 |
| `wireguard.private_key` | 必填。服务端私钥。客户端应填写对应的服务端公钥。 |
| `wireguard.addresses` | 必填。本机隧道地址，每个地址族最多一个。 |
| `wireguard.mtu` | 默认 1408，范围 1280–9000，两端建议一致。 |
| `wireguard.peers` | 至少一个对端，名称可自定义。 |
| `public_key` | 必填。对应客户端的公钥，不能重复。 |
| `allowed_ips` | 必填。此对端可以使用的隧道内源地址或网段。不同 Peer 不能重叠，也不能包含服务端自身地址。单台设备建议使用 IPv4 /32、IPv6 /128。 |
| `pre_shared_key` | 可选。启用时与客户端保持一致。所有密钥使用 32 字节的 Base64 编码。 |
| `speed_limit` | 可选。该 Peer 共享的上下行合计限速，省略不限速。 |
| `persistent_keepalive` | 可选。建立连接后的保活间隔，单位秒，省略或 0 关闭。 |

设备需自行填写分配的隧道地址。例如 `laptop` 在[客户端](../outbounds/wireguard.md)填写 `10.8.0.2/32`。路由可通过 `source_ip_cidrs` 区分设备。此入站用于转发 TCP 和 UDP，不提供 ICMP 或二层组网。
