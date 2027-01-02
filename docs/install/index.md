# 安装 Oxrift

在电脑上试用，按下面的步骤下载并运行内核。想用图形界面，请查看 [GUI 客户端](./gui.md)。在 Linux 服务器上接入机场面板，可以直接跳到[对接远程配置](#panels)。

## 下载二进制文件

打开 [GitHub 最新正式版](https://github.com/hajidishu/oxrift/releases/latest)，展开 **Assets**，按系统下载一个文件，放进单独的文件夹，无需解压。

| 系统 | 下载文件 |
| --- | --- |
| Windows x64 | [oxrift-windows-amd64.exe](https://github.com/hajidishu/oxrift/releases/latest/download/oxrift-windows-amd64.exe) |
| Linux x86_64 | [oxrift-linux-amd64](https://github.com/hajidishu/oxrift/releases/latest/download/oxrift-linux-amd64) |
| Linux aarch64 | [oxrift-linux-arm64](https://github.com/hajidishu/oxrift/releases/latest/download/oxrift-linux-arm64) |
| Windows ARM64 | `oxrift-windows-arm64.exe` |
| Windows 32 位 x86 | `oxrift-windows-386.exe` |
| Linux x86_64 静态版 | `oxrift-linux-amd64-musl` |
| Linux aarch64 静态版 | `oxrift-linux-arm64-musl` |
| Linux RISC-V 64（RV64GC） | `oxrift-linux-riscv64` |
| Linux RISC-V 64 静态版 | `oxrift-linux-riscv64-musl` |
| Linux ARMv7 硬浮点 | `oxrift-linux-armv7` 或 `oxrift-linux-armv7-musl` |
| Linux 32 位 x86 | `oxrift-linux-386` 或 `oxrift-linux-386-musl` |
| macOS Apple Silicon | `oxrift-darwin-arm64` |
| macOS Intel | `oxrift-darwin-amd64` |

Linux 和 macOS 可运行 `uname -m` 查看架构。Linux 用户可用 `getconf GNU_LIBC_VERSION` 查看版本。glibc 低于 2.35 或使用 Alpine Linux 时选对应的 musl 静态版。使用一键安装脚本时会自动选择。

`386` 表示支持 SSE2 的 32 位 x86，`armv7` 使用硬浮点 ABI。64 位内核搭配 32 位 Linux 用户空间时，可用 `getconf LONG_BIT` 确认位数，输出 `32` 时选择对应的 32 位版本。

v0.0.7 仅包含表中前三个文件。其他构建请在包含它们的版本中下载。`oxrift-ffi-*` 和 `Oxrift.xcframework.zip` 供[客户端开发者](../gui.md#嵌入式调用)使用，不能直接启动。

## 创建配置文件

在下载的程序旁新建两个纯文本文件。Windows 请在文件资源管理器中显示文件扩展名，确认文件名末尾没有多余的 `.txt`。

**oxrift.yaml** 指定要加载的配置文件。

```yaml
schema_version: 2
config_files:
  home: ./config.yaml  # home 是自定义的配置名
```

**config.yaml** 在本机开启 HTTP 和 SOCKS5 共用的代理端口。

```yaml
inbounds:
  local:  # local 是自定义的入站名
    protocol: mixed
    listen: "127.0.0.1:7890"
```

## 检查并启动

在程序所在文件夹打开终端。先执行检查命令，检查通过后再启动。

### Windows

在「设置 → 系统 → 系统信息」查看系统类型。下面以 x64 为例，ARM64 和 32 位用户请分别把文件名中的 `amd64` 换成 `arm64` 和 `386`。在文件夹地址栏输入 `powershell` 并回车，依次运行以下命令。

```powershell
.\oxrift-windows-amd64.exe check --config oxrift.yaml
.\oxrift-windows-amd64.exe run --config oxrift.yaml
```

### Linux

以下以 x86_64 为例。其他版本请将三行中的 `oxrift-linux-amd64` 换成实际下载的文件名。

```bash
chmod +x oxrift-linux-amd64
./oxrift-linux-amd64 check --config oxrift.yaml
./oxrift-linux-amd64 run --config oxrift.yaml
```

### macOS

在终端进入下载目录。Apple Silicon 运行以下命令，Intel 用户将 `arm64` 换为 `amd64`。

```bash
chmod +x oxrift-darwin-arm64
./oxrift-darwin-arm64 check --config oxrift.yaml
./oxrift-darwin-arm64 run --config oxrift.yaml
```

上面的本地代理不需要管理员权限。启用[原生 TUN](../inbounds/tun.md)时，确认配置可信后在启动命令前加 `sudo`。

## 验证代理

保持终端开启，在应用的代理设置中选择 HTTP 或 SOCKS5，服务器填 `127.0.0.1`，端口填 `7890`，然后打开网页。也可以另开终端测试，Windows PowerShell 请将 `curl` 换成 `curl.exe`。

```bash
curl -I -x http://127.0.0.1:7890 https://example.com
```

收到网站的 HTTP 响应头说明请求已通过本地代理。示例默认直连，公网 IP 不会改变。要使用远程节点，请按[推荐配置](../configuration-example.md)填写出站和路由。希望应用自动使用代理，可设置[系统代理](../system-proxy.md)。

按 `Ctrl+C` 停止内核。停止后记得关闭应用内设置的代理。

## 对接远程配置（机场） {#panels}

已经在面板建好节点的管理员，直接选择对应教程。每条命令都会安装内核并接入面板，无需提前创建上面的两个文件。

| 接口 | 需要从面板复制的内容 |
| --- | --- |
| [V2Node](./v2node.md) | 面板地址、节点 ID、节点通讯密钥 |
| [PPanel](./ppanel.md) | 节点 API 基础地址、服务器 ID、节点密钥 |
| [XBNode（Xboard）](./xbnode.md) | 面板地址、机器 ID、机器 Token |

## Linux 服务安装

如果只想让 Oxrift 开机自启，稍后再配置节点，在使用 systemd 的 Linux 上用 root 执行以下命令。下载需要 curl 或 wget。

```bash
(curl -fsSLo oxrift-install.sh https://raw.githubusercontent.com/hajidishu/oxrift/main/scripts/install.sh || wget -qO oxrift-install.sh https://raw.githubusercontent.com/hajidishu/oxrift/main/scripts/install.sh) && bash oxrift-install.sh
```

首次安装后服务会等待配置。运行 `oxriftctl edit` 编辑主配置 `/etc/oxrift/oxrift.yaml`，正常退出编辑器后服务自动重启。使用前面的本地示例时，还需将 `config.yaml` 放在 `/etc/oxrift/` 下。

运行 `oxriftctl` 打开管理菜单，可查看日志、重启、更新或卸载。卸载时选择保留配置和缓存，之后重新安装就能继续使用。
