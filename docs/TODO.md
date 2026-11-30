# 待办

- **GeoSite / GeoIP**。加载域名和地理 IP 数据库，并支持在路由里引用分类。
- **UDP 二级代理**。补齐普通 VLESS UDP、Shadowsocks、Hysteria2 和 TUIC 入站的代理出站。QUIC 入站转发时需保留会话标识、目标及回包来源。
- **按用户分流**。用认证后的节点账号匹配路由。V2Node 托管节点按当前面板绑定下的用户 ID 匹配。
- **DNS 监听和路由解析**。提供可选的 UDP/TCP DNS 监听，并让路由按需查询目标地址以匹配 CIDR。
- **Fake-IP**。与 TUN 流量接管一起实现域名映射及回收。
