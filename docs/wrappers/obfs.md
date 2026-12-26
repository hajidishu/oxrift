# simple-obfs

在 [Shadowsocks 入站](../inbounds/shadowsocks.md) 和[出站](../outbounds/shadowsocks.md) 中选择相同的模式。

## 入站

```yaml
wrapper:
  type: obfs
  mode: http
```

## 出站

```yaml
wrapper:
  type: obfs
  mode: http
  host: "www.example.com"  # 可选
```

| 字段 | 说明 |
| --- | --- |
| `type` | 填写 `obfs`。 |
| `mode` | 必填。`obfs-http` 节点填 `http`，`obfs-tls` 节点填 `tls`。 |
| `host` | 仅出站可填。默认为节点的 `server`，填写域名或 IP，不含端口和路径。连接地址仍由 `server` 和 `port` 决定。 |

`mode: tls` 只指定封装格式，无需证书。若对端还启用了独立的 TLS 连接，两端另行配置 [`security`](../security/tls.md)。
