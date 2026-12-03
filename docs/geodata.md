# GeoSite 和 GeoIP

在代理配置文件的 `geodata` 中指定数据源。同一份配置的路由按数据库中的分类名引用它们，[DNS 规则](dns.md#dns-规则)也可以引用 GeoSite 分类。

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
| `geodata.geosite`、`geodata.geoip` | 每项可独立选择 `url` 或 `file`。只配置路由使用的数据类型。 |
| `file` | 本地 `.dat` 文件。相对路径以声明它的代理配置文件所在目录为准。 |
| `url` | 远程 HTTPS 地址。支持 `.dat` 和 `.dat.gz`，也允许回环 HTTP。 |
| `sha256` | 远程数据的可选 SHA-256，填写 64 位十六进制。校验下载文件原始字节，包括 `.dat.gz` 的压缩层。 |
| `geodata.refresh_interval` | 远程数据的刷新间隔，默认 `"24h"`。 |

支持 Xray 和 V2Ray 的 Protobuf `.dat` 文件。可使用 MetaCubeX、Loyalsoldier、XTLS 或 V2Fly 的发布地址，V2Fly 的 GeoSite 文件名为 `dlc.dat`。 [MetaCubeX](https://github.com/MetaCubeX/meta-rules-dat) · [Loyalsoldier](https://github.com/Loyalsoldier/v2ray-rules-dat) · [XTLS](https://github.com/XTLS/Xray-rules-dat) · [V2Fly GeoSite](https://github.com/v2fly/domain-list-community) · [V2Fly GeoIP](https://github.com/v2fly/geoip)

远程数据按配置来源分别缓存在 `oxrift.yaml` 同目录下的 `.oxrift-cache/geodata/` 中。首次使用 URL 时下载数据。从缓存启动后会在后台检查更新，后续按刷新间隔检查。下载失败、文件损坏或新版缺少正在使用的分类时，继续使用上一版数据。需要多台节点使用同一版本时，可以填写固定版本的 URL 和 `sha256`。

| `match` 字段 | 用法 |
| --- | --- |
| `geosite` | 按分类匹配目标域名。`google@ads` 只匹配该分类中带 `ads` 属性的条目。多个属性须同时存在，例如 `group@a@b`。 |
| `geoip` | 按分类匹配目标 IPv4 或 IPv6 地址。开启[目标解析](routing.md#解析域名后按-ip-选路)后，也可以匹配域名解析出的 IP。`in-cn@cmcc` 这样的名称引用数据库里的完整分类。 |
| `source_geoip` | 按分类匹配连接或会话的来源 IP。 |

分类名和属性名忽略 ASCII 大小写。同一列表中任一分类命中即可。域名和目标 IP 任一命中就可转发时，用 `or` 组合。更多规则组合见 [路由](routing.md)。
