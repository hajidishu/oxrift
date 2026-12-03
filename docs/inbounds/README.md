# 入站通用字段

在代理配置文件的 `inbounds` 下为每个监听入口取一个名称。名称可自定，在同一文件内须唯一。路由用这个名称匹配入站。

```yaml
inbounds:
  local:  # “local”为可自定义的入站名
    protocol: socks5
    listen: "127.0.0.1:1080"

  private:  # “private”为可自定义的入站名
    protocol: vless
    listen: "0.0.0.0:30443"
    user_set: private_users  # 引用同一文件中的用户集合
    transport: { type: raw }  # TCP 传输
    security:
      type: tls
      certificate_file: "./certs/private.crt"
      private_key:
        file: "./certs/private.key"
    multiplex:
      enabled: true  # 接受 sing-mux 承载连接

user_sets:
  private_users:  # “private_users”为可自定义的用户集合名
    alice:  # “alice”为可自定义的用户名
      uuid: "4b39503a-89ba-4e56-912b-99a97345983a"
      speed_limit: "100Mbps"
      device_limit: 2
```

| 字段 | 说明 |
| --- | --- |
| `protocol` | 必填。选择下方[支持的协议](#协议)，协议页列出专属字段。 |
| `listen` | 必填。监听地址和端口，例如 `"127.0.0.1:1080"` 或 `"[::1]:1080"`。进程内的所有监听地址统一检查冲突。 |
| `user_set` | 引用本文件的[用户集合](#用户集合)，是否必填由协议决定。 |
| `transport` | 可选，默认 RAW (TCP)。见[传输方式及字段](../transports/README.md)。使用内建传输的协议按协议页填写。 |
| `security` | 可选。示例使用 [TLS 入站](../security/tls.md#入站)，可用类型见[安全设置](../security/README.md)。 |
| `multiplex` | 可选。在普通 VLESS 或 VMess 入站接受 [sing-mux](../multiplex.md#服务端)。 |

## 用户集合

`user_sets` 与 `inbounds` 同级。集合名和集合内的用户名可自定。改集合名时同步更新 `user_set` 引用。

凭据字段由协议决定。用户可选填 `speed_limit` 和 `device_limit`，分别是带单位的速率上限和同时在线的不同来源 IP 数上限。入站使用本文件的[路由](../routing.md)，省略路由时默认直连。

## 协议

- [HTTP](http.md)
- [TUN](tun.md)
- [REDIRECT](redirect.md)
- [TPROXY](tproxy.md)
- [SOCKS5](socks5.md)
- [VLESS](vless.md)
- [VMess](vmess.md)
- [Trojan](trojan.md)
- [AnyTLS](anytls.md)
- [Mieru](mieru.md)
- [Shadowsocks](shadowsocks.md)
- [Hysteria2](hysteria2.md)
- [TUIC](tuic.md)
- [Snell](snell.md)
- [MASQUE](masque.md)
- [NaïveProxy](naive.md)
