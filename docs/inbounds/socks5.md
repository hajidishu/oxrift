# SOCKS5 入站

下面是一份使用直连出站的 `client.yaml`。

```yaml
schema_version: 1
mode: client

inbounds:
  local:
    protocol: socks5
    listen: "127.0.0.1:1080"

outbounds:
  direct:
    protocol: direct

routing:
  default_outbound: direct
```

`protocol` 填写 `socks5`。本地客户端把 SOCKS5 代理地址设置为 `127.0.0.1:1080`。该示例使用回环监听和无认证模式。

其他监听字段见[入站通用字段](README.md)。使用远程代理时，按需添加[代理提供者](../proxy-providers.md)和[出站组](../outbound-groups.md)，再在[路由](../routing.md)指定去向。
