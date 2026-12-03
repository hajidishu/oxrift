
# HTTP 入站

```yaml
inbounds:
  local_http:  # “local_http”为可自定义的入站名
    protocol: http
    listen: "127.0.0.1:7890"
```

| 字段 | 说明 |
| --- | --- |
| `protocol` | 填 `http`，使用本地无认证 TCP 入口。 |
| `listen` | 必填，填写回环 IP 和 TCP 端口，例如 `127.0.0.1:7890`。 |

应用可访问普通 HTTP 网站，也可通过 CONNECT 连接 HTTPS 网站。Oxrift 根据请求的域名或 IP 选择出站。可以在应用内填写此地址，也可以通过 [系统代理](../system-proxy.md) 启用。

```sh
curl --proxy http://127.0.0.1:7890 https://example.com
```
