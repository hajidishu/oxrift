# 对接 V2Node

## 1. 在面板准备节点

在支持 V2Node 接口的面板中创建节点，设置协议和监听端口并启用。记录分配给这台服务器的节点 ID，复制面板的节点通讯密钥。

确认服务器防火墙和云平台安全组已放行节点需要的端口和协议。

## 2. 安装并接入

在[支持的 Linux 服务器](./index.md)上使用 root 执行。系统需要 systemd 和 curl 或 wget。已有服务会重启，当前连接会中断。

将 `https://panel.example.com` 换成面板基础地址，把 `12,13` 换成节点 ID，最后替换 `节点通讯密钥`。只接一个节点就填 `12`。

```bash
(curl -fsSLo oxrift-install.sh https://raw.githubusercontent.com/hajidishu/oxrift/main/scripts/install.sh || wget -qO oxrift-install.sh https://raw.githubusercontent.com/hajidishu/oxrift/main/scripts/install.sh) && bash oxrift-install.sh --interface v2node --api-host 'https://panel.example.com' --node-id '12,13' --api-key '节点通讯密钥'
```

命令中的密钥可能保存在终端历史中。也可以参考 [V2Node 配置字段](../panels/v2node.md)，手动写入 `oxrift.yaml`。

## 3. 确认节点上线

```bash
oxriftctl status
oxriftctl log
```

确认服务显示 `active (running)`。核对日志中的节点 ID 和用户同步结果。如果只有部分节点上线，逐个检查这些节点是否已启用、监听端口是否重复。 按 `Ctrl+C` 退出日志查看，服务会继续运行。

回到面板确认节点在线，再用订阅中的对应节点访问网页，检查流量是否回传。

## 追加面板或更换密钥

再次运行安装命令，脚本会保留已有配置，按接口、面板地址和 ID 去重。更换已有密钥请用 `oxriftctl edit`，保存退出后自动重启。
