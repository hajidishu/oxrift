# 拒绝出站

```yaml
outbounds:
  blocked:
    protocol: reject
```

`protocol` 填写 `reject`。在[路由规则](../routing.md)中指定 `outbound: blocked`，匹配的连接会被拒绝。
