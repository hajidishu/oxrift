# GeoSite 和 GeoIP

在代理配置文件的 `geodata` 中指定数据源。路由和 [DNS](dns.md) 可以按分类名引用同一份数据。

```yaml
geodata:
  geosite:
    url: "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat"
  geoip:
    file: "./geodata/geoip.dat"
  refresh_interval: "24h"

outbounds:
  direct:  # 键名“direct”可自定义，协议值 direct 表示直连
    protocol: direct
  block:  # “block”为可自定义的出站名
    protocol: reject

routing:
  rules:
    - match:
        geosite: ["category-ads-all"]  # 数据库中的分类名
      outbound: block
    - match:
        geoip: ["private"]
        destination_ports: [25]
      outbound: block
  default_outbound: direct
```

| 数据源字段 | 用法 |
| --- | --- |
| `geodata.geosite`、`geodata.geoip` | 每种类型可填写单个来源或一组具名来源。每个来源选择 `url` 或 `file`。 |
| `file` | 本地 `.dat` 文件。相对路径以声明它的代理配置文件所在目录为准。 |
| `url` | 远程 HTTPS 地址。支持 `.dat` 和 `.dat.gz`，也允许回环 HTTP。 |
| `sha256` | 远程数据的可选 SHA-256，填写 64 位十六进制。校验下载文件原始字节，包括 `.dat.gz` 的压缩层。 |
| `geodata.refresh_interval` | 远程数据的默认刷新间隔，默认 `"24h"`。单个远程来源的 `refresh_interval` 优先生效。 |

支持 Xray 和 V2Ray 的 Protobuf `.dat` 文件。可使用 MetaCubeX、Loyalsoldier、XTLS 或 V2Fly 的发布地址，V2Fly 的 GeoSite 文件名为 `dlc.dat`。 [MetaCubeX](https://github.com/MetaCubeX/meta-rules-dat) · [Loyalsoldier](https://github.com/Loyalsoldier/v2ray-rules-dat) · [XTLS](https://github.com/XTLS/Xray-rules-dat) · [V2Fly GeoSite](https://github.com/v2fly/domain-list-community) · [V2Fly GeoIP](https://github.com/v2fly/geoip)

只打开或下载规则引用的数据源，按需构建分类匹配器。远程数据按配置来源分别缓存在 `oxrift.yaml` 同目录下的 `.oxrift-cache/geodata/` 中。首次使用 URL 时下载数据。从缓存启动后会在后台检查更新，后续按刷新间隔检查。下载失败、文件损坏或新版缺少正在使用的分类时，继续使用上一版数据。需要多台节点使用同一版本时，可以填写固定版本的 URL 和 `sha256`。

| `match` 字段 | 用法 |
| --- | --- |
| `geosite` | 按分类匹配目标域名。`google@ads` 只匹配该分类中带 `ads` 属性的条目。多个属性须同时存在，例如 `group@a@b`。 |
| `geoip` | 按分类匹配目标 IPv4 或 IPv6 地址。开启[目标解析](routing.md#解析域名后按-ip-选路)后，也可以匹配域名解析出的 IP。`in-cn@cmcc` 这样的名称引用数据库里的完整分类。 |
| `source_geoip` | 按分类匹配连接或会话的来源 IP。 |

分类名和属性名忽略 ASCII 大小写。同一列表中任一分类命中即可。域名和目标 IP 任一命中就可转发时，用 `or` 组合。更多规则组合见 [路由](routing.md)。

## 多个数据库

给每个来源取名，在规则中填写 `来源名:分类名`。例如，下面的规则先拦截本地广告库里的域名，再将国内域名和国内 IP 直连。示例假设已有 `block`、`direct` 和 `proxy` 三个出站。

```yaml
geodata:
  refresh_interval: 24h
  geosite:
    meta:  # “meta”为自定义来源名
      url: "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat"
      refresh_interval: 12h  # 只对这个来源生效
    custom:  # “custom”为自定义来源名
      file: "./geo/custom.dat"
  geoip:
    default:  # 固定名称，允许规则省略来源名
      file: "./geo/geoip.dat"
    office:  # “office”为自定义来源名
      file: "./geo/office.dat"

routing:
  default_outbound: proxy
  rules:
    - match: { geosite: ["custom:ads"] }
      outbound: block
    - match: { geosite: ["meta:cn", "custom:domestic"] }
      outbound: direct
    - match: { geoip: ["cn", "office:internal"] }
      outbound: direct
```

- 单个来源的简写等价于名为 `default` 的来源。`cn` 和 `default:cn` 指向同一个分类。没有 `default` 时必须写来源名。使用单个来源简写时，若库内原有分类名包含冒号，优先按完整分类名匹配。
- 来源名区分大小写，不能包含空白、`:` 或 `@`。GeoSite 和 GeoIP 可以使用相同的来源名。两个库的同名分类互不合并。
- `meta:google@ads` 按属性筛选 GeoSite 条目。`office:in-cn@cmcc` 中的 `in-cn@cmcc` 是完整的 GeoIP 分类名。
- `source_geoip`、DNS 规则、Fake-IP 排除规则和 DNS 应答过滤都支持相同的引用方式。各远程来源独立刷新，更新失败时保留该来源的上一版数据。
