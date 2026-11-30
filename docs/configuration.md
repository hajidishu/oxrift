# 全局配置

Oxrift 的 v1 配置草案使用 YAML 1.2。客户端通常使用 `client.yaml`，服务端使用 `server.yaml`。下面的全局字段可以放在主配置开头。

```yaml
schema_version: 1
mode: server

logging:
  level: info

limits:
  max_connections: 10000
  handshake_timeout: "10s"
  connect_timeout: "5s"
  idle_timeout: "5m"
  relay_buffer_budget: "128MiB"
```

| 字段 | 说明 |
| --- | --- |
| `schema_version` | 必填。v1 填写 `1`。 |
| `mode` | 必填。可选 `client`、`server`。客户端至少定义一个入站。服务端至少声明一项面板接入或一个手动节点文件。 |
| `logging.level` | 默认 `info`。可选 `error`、`warn`、`info`、`debug`、`trace`。 |
| `limits.max_connections` | 进程的并发连接上限，填写正整数。 |
| `limits.handshake_timeout` | 入站握手的时间上限。 |
| `limits.connect_timeout` | 出站拨号的时间上限。 |
| `limits.idle_timeout` | 连接无流量时的回收时间。 |
| `limits.relay_buffer_budget` | 进程的转发缓冲总预算。 |
| `local_nodes_file` | 服务端可选。路径和文件格式见[手动节点](inbounds/README.md#手动节点)。 |
| `dns` | 可选。选择 Oxrift 发起域名解析时使用的 [DNS 上游](dns.md)。 |
| `geodata` | 可选。[GeoSite 和 GeoIP](geodata.md) 路由规则引用的数据源。 |

`limits` 可省略。以上容量和时间均为示例，默认值随实现和压测确定。

时间和容量使用带单位的字符串，例如 `"10s"`、`"128MiB"`。相对路径以声明该字段的本地文件为基准。秘密引用填写 `env` 或 `file`，分别指定环境变量名或本地文件路径。配置错误会指出来源文件和字段路径。

## 配置专题

- [DNS](dns.md)
- [路由](routing.md) · [规则提供者](rule-providers.md)
- [入站通用字段](inbounds/README.md)
- [出站通用字段](outbounds/README.md) · [出站组](outbound-groups.md) · [代理提供者](proxy-providers.md)
- [多路复用](multiplex.md)
- [传输配置](transports/README.md)
- [安全设置](security/README.md)
- [V2Node 接口](panels/v2node.md)
