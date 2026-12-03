# 规则提供者

在代理配置文件的 `rule_providers` 中定义具名域名集合。DNS 规则用 `rule_set` 引用它，路由规则用 `match.rule_set` 引用同一个集合。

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
| `format` | 必填，填写 `native_yaml`。 |
| `refresh_interval` | URL 的刷新间隔，默认 `"1h"`，最短 `"1s"`。 |

## 规则文件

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
