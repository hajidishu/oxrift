
# 系统代理

Windows 上可以让 Oxrift 启动时把当前用户的系统代理指向一个 [HTTP 入站](inbounds/http.md) 或 [Mixed 入站](inbounds/mixed.md)。

```yaml
schema_version: 2
config_files:
  personal: "./config.yaml"  # “personal”为可自定义的实例名

system_proxy:
  enabled: true
  config: personal  # 引用 config_files 下的实例名
  inbound: local_http  # 引用该实例的 HTTP 入站名
```

| 字段 | 说明 |
| --- | --- |
| `enabled` | 默认 `false`。填 `true` 时，Oxrift 启动后启用系统代理。 |
| `config` | 启用时必填。引用 `config_files` 下的本地配置实例。 |
| `inbound` | 启用时必填。引用该实例内监听固定端口的 HTTP 或 Mixed 入站。 |

正常退出会恢复原代理设置。强制结束后的恢复在下次启动时执行。期间如果你已手动改过代理设置，就保留新设置。

浏览器等读取 Windows 系统代理的应用会使用这一入口。入站启用认证后，由应用提供用户名和密码。游戏 UDP 和自定义网络设置的应用可以使用 TUN。
