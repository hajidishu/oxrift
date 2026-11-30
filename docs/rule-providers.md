# 规则提供者

> 功能设计草案，待实现。

`rule_providers` 从远程文件加载匹配条件。在[路由](routing.md)的 `match.rule_set` 引用其名称，路由规则的 `outbound` 决定命中后的去向。

```yaml
rule_providers:
  work_sites:  # “work_sites”为可自定义的规则提供者名称
    url: "https://config.example.net/work-sites.yaml"
    format: native_yaml
    refresh_interval: "1h"
```

| 字段 | 说明 |
| --- | --- |
| `url` | 必填。规则文件的 HTTPS 地址。 |
| `format` | 必填。填写 `native_yaml`。 |
| `refresh_interval` | 必填。刷新间隔。 |

## 远程规则文件

```yaml
schema_version: 1
rules:
  - domain_suffixes: ["example.org"]
  - ip_cidrs: ["192.0.2.0/24"]
```

每项填写一组匹配条件，任意一项命中即可。可用字段是 `domains`、`domain_suffixes`、`ip_cidrs` 和 `network`。

刷新通过校验后用于新连接。刷新失败时保留上一份有效数据。首次启动时，被引用的规则需要下载成功或已有有效缓存。
