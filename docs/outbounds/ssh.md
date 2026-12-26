# SSH 出站

通过 SSH 的 `direct-tcpip` 通道转发 TCP。服务端需要允许端口转发。域名直接交给 SSH 服务端解析。

```yaml
outbounds:
  office:  # 自定义出站名，供 routing 引用
    protocol: ssh
    server: "ssh.example.com"
    port: 22
    username: "alice"
    password: "replace-with-your-password"
    ssh:
      host_key: "ssh-ed25519 AAAA..."  # 替换为服务端完整公钥
      # private_key: { file: "./keys/id_ed25519" }  # 使用私钥时移除 password
      # private_key_passphrase: "replace-with-key-passphrase"
```

| 字段 | 说明 |
| --- | --- |
| `server`、`port` | SSH 服务器地址必填，端口默认 22。 |
| `username` | 必填，登录账号。 |
| `password` | 登录密码，与 `ssh.private_key` 二选一。 |
| `ssh.host_key` | 必填。通过可信渠道获取的 OpenSSH 格式主机公钥，如服务端的 `/etc/ssh/ssh_host_ed25519_key.pub` 内容。密钥不匹配时终止连接。 |
| `ssh.private_key` | 客户端私钥，支持文件引用或多行文本。 |
| `ssh.private_key_passphrase` | 加密私钥的口令，未加密时省略。 |

同一出站、相同源地址的连接复用 SSH 会话。仅支持原生 TCP，不支持 UDP。通用字段见[出站](README.md)。
