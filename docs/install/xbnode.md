# 对接 XBNode（Xboard）

## 1. 在面板准备节点

在 Xboard 的「服务器管理」中创建机器，将需要运行的节点分配给这台机器并启用。复制机器 ID 和该机器的 Token。

确认服务器防火墙和云平台安全组已放行节点需要的端口和协议。

## 2. 安装并接入

在[支持的 Linux 服务器](./index.md)上使用 root 执行。系统需要 systemd 和 curl 或 wget。已有服务会重启，当前连接会中断。

将 `https://panel.example.com` 换成 Xboard 基础地址，`7` 换成机器 ID，最后替换 `机器 Token`。一台机器只需执行一次，机器下的多个节点由面板统一下发。

```bash
(curl -fsSLo oxrift-install.sh https://raw.githubusercontent.com/hajidishu/oxrift/main/scripts/install.sh || wget -qO oxrift-install.sh https://raw.githubusercontent.com/hajidishu/oxrift/main/scripts/install.sh) && bash oxrift-install.sh --interface xbnode --api-host 'https://panel.example.com' --machine-id 7 --api-key '机器 Token'
```

命令中的密钥可能保存在终端历史中。也可以参考 [XBNode（Xboard） 配置字段](../panels/xbnode.md)，手动写入 `oxrift.yaml`。

## 3. 确认节点上线

```bash
oxriftctl status
oxriftctl log
```

确认服务显示 `active (running)`。核对日志中同步的节点列表。列表为空时，检查节点是否已绑定到这台机器并启用。以后给同一台机器新增节点，等待下一次同步即可。 按 `Ctrl+C` 退出日志查看，服务会继续运行。

回到面板确认节点在线，再用订阅中的对应节点访问网页，检查流量是否回传。

## 追加面板或更换密钥

再次运行安装命令，脚本会保留已有配置，按接口、面板地址和 ID 去重。更换已有密钥请用 `oxriftctl edit`，保存退出后自动重启。
