# 规则提供者

在代理配置文件的 `rule_providers` 中定义具名规则集合。DNS 规则用 `rule_set` 引用它，路由规则用 `match.rule_set` 引用同一个集合。

```yaml
rule_providers:
  work_sites:  # “work_sites”为可自定义的名称，改名时同步更新 rule_set
    file: "./rules/work-sites.yaml"
    format: native_yaml
  extra_sites:  # “extra_sites”为可自定义的名称
    url: "https://config.example.net/extra-sites.yaml"
    format: native_yaml
    refresh_interval: "1h"
```

| 字段 | 说明 |
| --- | --- |
| `file` | 本地文件路径，以声明它的代理配置文件为基准。每个提供者填写 `file` 或 `url`。 |
| `url` | 远程 HTTPS 地址，也接受回环地址上的 HTTP。 |
| `format` | 必填，填写 `native_yaml`、`mrs` 或 `srs`。 |
| `refresh_interval` | URL 的刷新间隔，默认 `"1h"`，最短 `"1s"`。 |

## 二进制规则集

```yaml
rule_providers:
  cn_ip:  # “cn_ip”为自定义名称
    file: "./cn.mrs"
    format: mrs
  google:  # “google”为自定义名称
    file: "./geosite-google.srs"
    format: srs
routing:
  default_outbound: proxy
  rules:
    - match: { rule_set: [google] }
      outbound: proxy
    - match: { rule_set: [cn_ip] }
      resolve_destination: true
      outbound: direct
```

- `mrs` 读取 Mihomo 的域名或 IP 地址集合。
- `srs` 读取 sing-box 的域名、域名后缀、关键词、Rust 正则、来源和目标 IP 范围、网络、来源和目标端口、进程名、进程路径及路径正则、包名、Wi-Fi 名称及其逻辑组合。包含 AdGuard、查询类型、BSSID 等未支持字段时整份加载失败。
- 每个二进制文件最大 16 MiB，解压后最多 64 MiB。也可以把 `file` 换成 `url`。
- 路由可以同时引用域名集和 IP 集，目标为域名时可按需解析。DNS 和 Fake-IP 排除只根据域名判断。

## 原生规则文件

```yaml
schema_version: 1
rules:
  - domain_suffixes: ["office.example.org"]
  - domains: ["git.example.net"]
  - domain_keywords: ["intranet"]
```

任意一条规则命中即匹配这个集合。支持 `domains`、`domain_suffixes`、`domain_keywords`、`domain_wildcards` 和 `domain_regexes`。同一条规则填写多个字段时，所有字段都要满足。文件最大 2 MiB，最多填写 64 条同时使用多个字段的规则。

远程文件缓存到 `oxrift.yaml` 旁的 `.oxrift-cache/rule-providers/`，按代理配置实例隔离。首次加载需要下载成功或已有有效缓存。更新会先验证完整文件，下载或校验失败时继续使用上一版。

## 引用规则集

```yaml
dns:
  default_nameserver: os
  nameserver:
    os: system  # “os”为可自定义的上游名称
    office: "udp://192.0.2.53"  # “office”为可自定义的上游名称
  rules:
    - rule_set: [work_sites]  # 引用上面定义的 work_sites
      nameserver: office
```

在路由中，将 `rule_set: [work_sites]` 放进对应规则的 `match`。列表里任意一个集合命中即可。见 [DNS 规则](dns.md#dns-规则) 和 [路由](routing.md#匹配条件)。
