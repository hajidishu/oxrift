# 对接 PPanel

## 1. 在面板准备节点

在 PPanel 的「维护 → 服务器」中添加服务器，启用需要的入站，再把订阅节点关联到对应入站。复制节点 API 基础地址、服务器 ID 和节点密钥。

确认服务器防火墙和云平台安全组已放行节点需要的端口和协议。

## 2. 安装并接入

在[支持的 Linux 服务器](./index.md)上使用 root 执行。系统需要 systemd 和 curl 或 wget。已有服务会重启，当前连接会中断。

将 `https://panel.example.com` 换成面板给出的节点 API 基础地址，`3,4` 换成服务器 ID，最后替换 `节点密钥`。只接一台服务器就填 `3`。这里使用服务器 ID，请勿填写订阅节点 ID 或监听 UUID。

```bash
(curl -fsSLo oxrift-install.sh https://raw.githubusercontent.com/hajidishu/oxrift/main/scripts/install.sh || wget -qO oxrift-install.sh https://raw.githubusercontent.com/hajidishu/oxrift/main/scripts/install.sh) && bash oxrift-install.sh --interface ppanel --api-host 'https://panel.example.com' --server-id '3,4' --api-key '节点密钥'
```

命令中的密钥可能保存在终端历史中。也可以参考 [PPanel 配置字段](../panels/ppanel.md)，手动写入 `oxrift.yaml`。

## 3. 确认节点上线

```bash
oxriftctl status
oxriftctl log
```

确认服务显示 `active (running)`。检查日志中是否加载了这台服务器启用的入站。若服务已启动但订阅无法连接，核对订阅节点关联的入站及其端口。 按 `Ctrl+C` 退出日志查看，服务会继续运行。

回到面板确认节点在线，再用订阅中的对应节点访问网页，检查流量是否回传。

## 追加面板或更换密钥

再次运行安装命令，脚本会保留已有配置，按接口、面板地址和 ID 去重。更换已有密钥请用 `oxriftctl edit`，保存退出后自动重启。
