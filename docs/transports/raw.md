# RAW (TCP)

RAW 直接通过 TCP 传输代理协议。配置放在入站或出站的 `transport` 下。

```yaml
transport:
  type: raw
```

`raw` 是默认值，`tcp` 是它的别名。RAW 可以搭配 [TLS](../security/tls.md) 或 [REALITY](../security/reality.md)，具体选择见[传输组合](README.md#vless-组合)。
