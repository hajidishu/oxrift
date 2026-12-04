
# HTTP 入站

```yaml
inbounds:
  local_http:  # “local_http”为可自定义的入站名
    protocol: http
    listen: "127.0.0.1:7890"
    user_set: proxy_users  # 可选，引用下方用户集合

user_sets:
  proxy_users:  # “proxy_users”为可自定义的用户集合名
    alice:  # “alice”为可自定义的用户名，不能含冒号
      password: "replace-with-your-password"
      # speed_limit: "100Mbps"  # 可选，用户速率上限
      # device_limit: 2  # 可选，同时在线的来源 IP 数上限
```

| 字段 | 说明 |
| --- | --- |
| `protocol` | 填 `http`，通过 TCP 接收 HTTP 请求。 |
| `listen` | 必填，填写 IP 和 TCP 端口。省略 `user_set` 时只允许回环地址。 |
| `user_set` | 可选，引用[用户集合](README.md#用户集合)并启用 HTTP Basic 代理认证。 |
| `password` | 启用认证时每位用户必填，用户名取用户集合内的键。 |

应用可访问普通 HTTP 网站，也可通过 CONNECT 连接 HTTPS 网站。认证适用于两种请求，缺少有效凭据时返回 `407`。Basic 凭据可被网络上的旁路观察者读取。Oxrift 根据请求的域名或 IP 选择出站。可以在应用内填写此地址，也可以通过 [系统代理](../system-proxy.md) 启用。

```sh
curl --proxy http://127.0.0.1:7890 --proxy-user "alice:replace-with-your-password" https://example.com
```
