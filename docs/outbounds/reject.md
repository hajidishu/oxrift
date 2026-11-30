# 拒绝出站

```yaml
outbounds:
  blocked:  # “blocked”为可自定义的出站名
    protocol: reject
```

`protocol` 填写 `reject`。在[路由规则](../routing.md)中指定 `outbound: blocked`，匹配的连接会被拒绝。
