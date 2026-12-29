
# 系统代理

Windows、macOS 和 Linux 桌面可以让 Oxrift 启动时把当前用户的系统代理指向一个 [HTTP 入站](inbounds/http.md) 或 [Mixed 入站](inbounds/mixed.md)。

```yaml
schema_version: 2
config_files:
  personal: "./config.yaml"  # “personal”为可自定义的实例名

system_proxy:
  enabled: true
  config: personal  # 引用 config_files 下的实例名
  inbound: local_http  # 引用该实例的 HTTP 入站名
  bypass: [localhost, "127.0.0.1", "::1", "*.example.com"]  # 可选，直接访问这些主机
```

| 字段 | 说明 |
| --- | --- |
| `enabled` | 默认 `false`。填 `true` 时，Oxrift 启动后启用系统代理。 |
| `config` | 启用时必填。引用 `config_files` 下的本地配置实例。 |
| `inbound` | 启用时必填。引用该实例内监听固定端口的 HTTP 或 Mixed 入站。 |
| `bypass` | 可选。省略时绕过 `localhost`、`127.0.0.1` 和 `::1`，Windows 的默认 IPv4 绕过范围为 `127.*`。填写列表会替换默认值，空列表表示不额外设置绕过项。 |

建议入站监听 `127.0.0.1:7890`。监听 `0.0.0.0` 或 `::` 时，入站需配置认证，系统代理使用对应的回环地址。支持主机名、IP 和 `*.example.com` 形式的域名，具体匹配效果取决于应用。绕过代理的请求不会经过 Oxrift 的路由规则。

## 平台要求

| 平台 | 使用方式 |
| --- | --- |
| Windows | 设置当前用户的 WinINet 代理。 |
| macOS | 修改主网络服务的 HTTP 和 HTTPS 代理，可能需要管理员授权。每 4 秒检查一次主网络服务，切换 Wi-Fi 和以太网时会尝试迁移设置。 |
| GNOME、Cinnamon | 在当前桌面用户的会话中运行。需要 `gsettings` 和对应的代理设置 schema。Cinnamon 优先使用自己的 schema，缺失时尝试 GNOME。 |
| KDE Plasma 5 / 6 | 使用桌面提供的 `kreadconfig5` 和 `kwriteconfig5` 或对应的 6 版工具，修改当前用户的 `kioslaverc`。 |

Linux 无桌面会话或缺少工具时，请关闭 `system_proxy.enabled`。系统服务通常无法访问登录用户的桌面会话。系统代理不设置终端的 `HTTP_PROXY` 等环境变量。

## 关闭与恢复

可以通过 [GUI 控制接口](gui.md#系统代理)动态开关。正常退出会恢复原代理设置。强制结束后的恢复在下次启动时执行。期间如果你已手动改过代理设置，就保留新设置。

浏览器等读取系统代理的应用会使用这一入口。入站启用认证后，由应用提供用户名和密码。游戏 UDP 和自定义网络设置的应用可以使用 TUN。
