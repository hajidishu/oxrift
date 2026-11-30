# GeoSite 和 GeoIP

在 `client.yaml` 或 `server.yaml` 中指定数据文件。路由按分类名引用它们。

```yaml
geodata:
  geosite:
    file: "./geodata/geosite.dat"
  geoip:
    file: "./geodata/geoip.dat"

outbounds:
  direct:
    protocol: direct
  block:
    protocol: reject

routing:
  rules:
    - match:
        geosite: ["category-ads-all"]
      outbound: block
    - match:
        geoip: ["private"]
        destination_ports: [25]
      outbound: block
  default_outbound: direct
```

`file` 的相对路径以主配置所在目录为基准。支持 Xray 和 V2Ray 的 Protobuf `.dat` 文件。可以下载 [MetaCubeX](https://github.com/MetaCubeX/meta-rules-dat)、[Loyalsoldier](https://github.com/Loyalsoldier/v2ray-rules-dat)、[XTLS](https://github.com/XTLS/Xray-rules-dat) 或 [V2Fly](https://github.com/v2fly/domain-list-community) 的数据。V2Fly 的 GeoSite 文件名为 `dlc.dat`。

| `match` 字段 | 用法 |
| --- | --- |
| `geosite` | 按分类匹配目标域名。`google@ads` 只匹配该分类中带 `ads` 属性的条目。多个属性须同时存在，例如 `group@a@b`。 |
| `geoip` | 按分类匹配请求直接提供的 IPv4 或 IPv6 地址。 |
| `source_geoip` | 按分类匹配连接或会话的来源 IP。 |

分类名和属性名忽略 ASCII 大小写。同一列表中任一分类命中即可。域名和目标 IP 任一命中就可转发时，用 `or` 组合。更多规则组合见 [路由](routing.md)。
