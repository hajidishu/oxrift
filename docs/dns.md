# DNS

`dns` 用于 Oxrift 自己发起的域名解析。省略时使用系统解析器。

```yaml
dns:
  default_server: public
  servers:
    public: "https://dns.example.net/dns-query"
    office: "udp://192.0.2.53:53"
  bootstrap_servers:
    - "udp://192.0.2.53:53"
  hosts:
    dev.example.org: ["192.0.2.10"]
  rules:
    - domain_suffixes: ["office.example.org"]
      server: office
```

| 字段 | 说明 |
| --- | --- |
| `servers` | 具名 DNS 上游。地址支持 `udp://`、`tcp://`、`tls://` 和 `https://`，分别对应普通 UDP、普通 TCP、DoT 和 DoH。DoH 地址包含请求路径。 |
| `default_server` | 配置了 `servers` 时必填。引用一个上游名称，用于未命中规则的查询。 |
| `bootstrap_servers` | 可选。上游地址本身使用域名时，用这里的 DNS 地址解析。填写以 IP 为主机的 `udp://` 或 `tcp://` 地址。省略时由系统解析。 |
| `hosts` | 可选。按完整域名填写静态 IPv4 或 IPv6 地址列表。 |
| `rules` | 可选。按顺序匹配 `domains` 或 `domain_suffixes`，命中后使用规则里的 `server`。 |

解析顺序为 `hosts`、首条命中的 DNS 规则、`default_server`。DoT 和 DoH 按服务器名称验证证书。代理把目标域名交给远端解析时，由远端决定 DNS 查询方式。
