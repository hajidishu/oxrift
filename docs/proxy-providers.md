# 代理提供者

> 历史设计草案，当前配置不支持这些字段。请由 GUI 解析订阅后生成 [出站组](outbound-groups.md)。

`proxy_providers` 从远程文件加载出站列表。草案中的 `provider` 用于引用这个列表。

```yaml
proxy_providers:
  work:  # “work”为可自定义的代理提供者名称
    url: "https://config.example.net/proxies.yaml"
    format: mihomo_yaml
    refresh_interval: "30m"
```

| 字段 | 说明 |
| --- | --- |
| `url` | 必填。订阅的 HTTPS 地址。 |
| `format` | 必填。`native_yaml` 读取 Oxrift 的 `outbounds` 列表。`mihomo_yaml` 读取 Mihomo 的 `proxies` 列表，具体条目以导入器支持范围为准。 |
| `refresh_interval` | 必填。刷新间隔。 |

## 原生代理文件

每项填写 `name` 和对应协议的[出站字段](outbounds/README.md)。名称在同一个提供者内唯一，列表顺序会保留。

```yaml
schema_version: 1
outbounds:
  - name: office  # “office”为可自定义的出站名
    protocol: vless
    server: "proxy.example.net"
    port: 443
    uuid: "123e4567-e89b-42d3-a456-426614174000"
    security:
      type: tls
      server_name: "proxy.example.net"
```

刷新通过校验后用于新连接。刷新失败时保留上一份有效数据。首次启动时，被引用的提供者需要下载成功或已有有效缓存。

Mihomo 格式的文件示例见[代理集合内容](https://wiki.metacubex.one/config/proxy-providers/content/)。
