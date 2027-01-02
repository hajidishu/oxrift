# GUI 内核接口

桌面客户端把 `oxrift gui` 作为子进程启动，使用私有管道连接标准输入和标准输出。每行发送一条 UTF-8 JSON 请求，按顺序读取一行响应。代理配置仍使用 [YAML](configuration.md)。

也可以由 GUI 先创建私有双向管道，让内核主动连接。Windows 使用字节模式的命名管道，例如 `oxrift gui --connect \\.\pipe\oxrift-demo`。Linux 和 macOS 使用 Unix 域套接字，例如 `oxrift gui --connect /run/user/1000/oxrift.sock`。套接字两端的有效 UID 必须一致。只允许当前用户访问该端点，实际部署应选用每次启动独立的名称。断开连接会停止内核。

## 快速开始

以下四行分别用于启动内核、查看状态、查看事件和退出。示例只监听本机回环地址。

```jsonl
{"op":"start","input":{"yaml":"schema_version: 2\nconfig_files: {home: config.yaml}","configs":{"home":"inbounds:\n  local: {protocol: mixed, listen: '127.0.0.1:7890'}\noutbounds:\n  direct: {protocol: direct}\nrouting: {default_outbound: direct}"},"track_connections":true}}
{"op":"status"}
{"op":"events"}
{"op":"stop"}
```

`home` 是自定义配置名，`local` 是自定义入站名，`direct` 是自定义出站名。后续操作的 `config`、`outbound` 引用对应名称。通过内存传入两份配置时无需创建 YAML 文件。

已有配置文件时可以直接传路径。

```json
{"op":"start","input":{"path":"/home/alice/.config/oxrift/oxrift.yaml"}}
```

- `path` 默认为当前工作目录下的 `oxrift.yaml`。即使使用内存配置，也建议传绝对路径作为相对路径和缓存的基准。
- `yaml` 可选，填写主配置的 YAML 文本。省略时读取 `path`。
- `configs` 可选，按 `config_files` 中的名称传入代理配置文本。没有提供文本的实例从文件读取。
- `track_connections` 默认关闭。开启后可查询、关闭单条连接，并在内存中保留最近 500 条关闭记录。GUI 模式始终累计各实例的上传、下载字节数。
- GUI 模式只加载本地代理配置。面板服务端继续使用 `oxrift run --config oxrift.yaml`。

每条请求最大 16 MiB。成功返回 `{"ok":true,"data":...}`，失败返回 `{"ok":false,"error":"..."}`。直接调用会等待操作完成。批量测速和耗时查询建议使用[后台任务](#后台任务)。只允许受信任的宿主程序使用，配置和错误信息可能包含敏感内容。

## 控制命令

| op | 其他字段及行为 |
| --- | --- |
| `version` | 返回内核版本和控制协议版本。 |
| `validate` | 与 `start` 使用相同的 `input`。解析配置并准备引用的资源，可能访问网络或更新缓存，不绑定入站端口。 |
| `start` | 传 `input`，启动一个运行实例。已运行时重复启动会报错。 |
| `stop` | 停止监听并清理系统资源。桌面子进程随后退出，重新启动时创建新进程。关闭输入管道也会触发停止。 |
| `status` | 返回运行状态、启动时长，以及各配置的出站名、活动 TCP/UDP 数量、累计流量和缓存条数。 |
| `reload` | 传 `config` 和可选的 `yaml`，更新单份代理配置。省略文本时重新读取该实例文件。 |
| `log_level` | 传 `level` 修改运行时日志等级，可填 `error`、`warn`、`info`、`debug`、`trace`。 |
| `events` | 取出并清空最近的日志和运行事件。最多保留 256 条，每条消息最多 2048 字节。 |
| `connections` | 传 `config`，可选 `after` 指定上一页最后一个连接 ID。每页最多 256 条。加 `closed: true` 查询已关闭记录，翻页使用 `closed_id`。 |
| `clear_closed` | 传 `config` 清空关闭记录，活跃连接和累计流量不受影响。 |
| `close` | 传 `config`，另选 `id`、`outbound`、`all: true` 之一。返回本次请求关闭的连接数量。 |
| `clear_dns` | 传 `config` 清除该实例的 DNS 应答缓存。 |
| `network_changed` | 宿主检测到网络切换后调用，清除各实例 DNS 应答缓存。 |

## 活跃与已关闭连接

启动时设置 `track_connections: true`。每份配置独立保留最近 500 条已关闭的 TCP 连接和 UDP 会话，重启后清空。可用 `status` 中的 `tcp`、`udp` 和 `closed` 显示数量。

```jsonl
{"op":"connections","config":"home"}
{"op":"connections","config":"home","closed":true}
{"op":"close","config":"home","id":42}
{"op":"clear_closed","config":"home"}
```

| 字段 | 含义 |
| --- | --- |
| `id`、`closed_id` | 连接 ID 和关闭顺序号。列表按各自序号升序返回，下一页把对应序号传给 `after`。关闭顺序与建立顺序可以不同。 |
| `source`、`original` | 来源地址与路由收到的原始目标，均带端口。 |
| `host`、`port`、`target` | 实际交给出站的主机、端口和组合地址。`sniffed` 为嗅探域名。 |
| `peer` | 直连时套接字连接的目标 IP 和端口。代理远端解析的地址可能不可见，缺失时为 `null`。 |
| `inbound`、`inbound_protocol`、`network` | 入站 ID、入站协议及 `tcp` 或 `udp`。 |
| `outbound_path`、`outbound` | 完整出站链和最终节点。 |
| `rule`、`rule_label` | 子规则展开后的序号，从 0 开始，以及建立时的规则摘要。走默认出站时为 `null` 和 `Match`。 |
| `process_name`、`process` | 进程名和可执行文件路径。移动端可返回包名。系统权限不足或无法找到来源时为 `null`。 |
| `started_ms`、`closed_ms`、`age_ms` | 开始和结束的 Unix 毫秒时间戳，以及持续毫秒数。活跃连接的结束时间为 `null`。 |
| `upload`、`download` | 出站有效载荷字节数，不含传输层开销。 |
| `upload_bytes_per_second`、`download_bytes_per_second` | 两次采样之间的平均字节速率，首次从建立时算起。间隔不足 200 毫秒沿用上次值，关闭后为 0。建议每秒查询一次。 |

## 切换出站

配置了 `routing.default_outbound` 就能切换默认出口，无需创建手动组。用 `status` 读取各配置的 `outbounds`、显示名映射 `outbound_labels`、当前 `default_outbound` 和 `interrupt_existing_connections`。

以下示例沿用[出站组](outbound-groups.md)中的 ID。每行是一条独立请求。

```jsonl
{"op":"set_default_outbound","config":"home","outbound":"jp"}
{"op":"set_interrupt_existing_connections","config":"home","enabled":true}
{"op":"select_outbound","config":"home","group":"video","member":"hk"}
{"op":"outbound_groups","config":"home"}
{"op":"test_group","config":"home","group":"auto"}
{"op":"outbound_health","config":"home"}
```

- `set_default_outbound` 接受普通出站或组 ID，只改变未命中显式路由规则的流量。
- `set_interrupt_existing_connections` 修改后续切换行为。开启时仅关闭经过被切换路径的已有连接，关闭时保留旧连接。无需开启 `track_connections`。
- `select_outbound` 只修改指定 `select` 组。所有引用该组的规则与 DNS 上游都使用新选择，已有 DNS 应答缓存仍按 TTL 生效。
- `outbound_groups` 返回组信息。`selected` 和 `udp_selected` 分别指 TCP 和 UDP 的直接成员，`resolved` 是 TCP 最终出口。没有固定选择或无可用成员时返回 `null`。
- `test_group` 异步触发自动组检查。`outbound_health` 按组和成员返回最近的 `alive` 和 `delay_ms`。未检测时两者均为 `null`，失败时 `alive` 为 `false`。
- 开启连接追踪后，`connections` 的 `outbound_path` 按顺序列出组和最终节点，例如 `["video","auto","hk"]`。

运行时选择不会写回 YAML。热重载会保留仍然有效的手动选择和中断开关，失效的选择回退到新配置。进程重启后由 GUI 恢复偏好。

## 系统代理

启动后可动态接管或释放[系统代理](system-proxy.md)。修改只在本次运行生效，不写回 YAML。

```jsonl
{"op":"set_system_proxy","enabled":true,"config":"home","inbound":"local","bypass":["localhost","127.0.0.1","::1"]}
{"op":"system_proxy_status"}
{"op":"set_system_proxy","enabled":false}
```

启用时指定配置和 HTTP 或 Mixed 入站。`bypass` 省略时沿用主配置。关闭时只需传 `enabled: false`。切换前无需停止内核，修改被接管的入站端口前请先关闭系统代理。

`system_proxy_status` 返回 `supported`、`backend`、`enabled`、`effective`、`config`、`inbound`、`address` 和 `bypass`。`supported` 表示检测到了支持的后端，不保证拥有写权限。`enabled` 表示内核正在管理代理，`effective` 表示系统设置与接管时写入的值一致。

## 热重载

```json
{"op":"reload","config":"home","yaml":"inbounds:\n  local: {protocol: mixed, listen: '127.0.0.1:7890'}\noutbounds:\n  block: {protocol: reject}\nrouting: {default_outbound: block}"}
```

提交完整的代理配置。路由、DNS、规则集和出站可一起替换，校验失败时沿用原配置。已建立的连接及复用会话可继续使用旧策略。需要立即断开时先启用连接追踪，再使用 `close`。

HTTP、SOCKS5 和 Mixed 可单独修改 `listen`，但被系统代理选中的端口除外。新端口占用时保留原监听，更换成功后旧端口的连接会关闭。

修改主配置、其他入站设置、账号集合、Fake-IP 开关、地址池、容量或 TTL 时需要重新启动。含自动证书、WireGuard 入站或 TPROXY 入站的实例请先检查 `status` 中的 `reloadable`。

## 连通性测试

```jsonl
{"op":"tcp_ping","host":"example.org","port":443}
{"op":"dns_test","config":"home","host":"example.org"}
{"op":"url_test","config":"home","outbound":"direct","url":"https://example.org/"}
{"op":"http_request","config":"home","outbound":"direct","url":"https://example.org/"}
```

`tcp_ping` 直接建立 TCP 连接。`dns_test` 使用实例的解析器，可用 `nameserver` 指定单个上游，可能命中 hosts 或缓存。`url_test` 通过指定出站请求 URL，返回响应头到达时的 `elapsed_ms` 和 HTTP 状态码。`http_request` 还返回最多 1 MiB 的 UTF-8 正文。请求使用 GET，支持 HTTP 和 HTTPS，不自动跟随重定向。单次测试超时 15 秒。

## 路由调试

`route_test` 预览新连接会走哪条规则和哪个节点。不会向目标建立业务连接，也不会消耗轮询组的下一次选择。涉及按 IP 分流时可能访问 DNS，DNS 自己的代理出站仍按正常方式选路。

```jsonl
{"op":"route_test","config":"home","host":"www.example.org","port":443}
{"op":"route_test","config":"home","host":"192.0.2.1","port":443,"network":"tcp","inbound":"local","source":"127.0.0.1:52100","protocol":"tls","sniffed":"www.example.org"}
```

- `host` 填域名或 IP，`port` 填目标端口。`network` 默认 `tcp`，也可填 `udp`。`source` 默认 `127.0.0.1:0`，`inbound` 默认空字符串。涉及来源或入站条件时请传真实值。
- `protocol` 可选 `http`、`tls`、`quic`。`sniffed` 模拟已经嗅探到的域名，需同时提供协议。预览不解析报文，也没有已认证的用户身份。
- `rule` 和 `rule_label` 给出命中序号与规则摘要。走默认出站时分别为 `null` 和 `Match`。`outbound_path` 按顺序列出组和最终节点，`action` 为 `direct`、`proxy` 或 `reject`。
- `checked` 为已检查规则数。`steps` 展示前 256 条的初次匹配结果，`miss` 表示跳过，`match` 表示命中，`resolve` 表示需要结合 DNS 结果判断。
- `lookups` 列出路由解析时选用的主上游组、返回地址和错误。可能命中缓存或 hosts，不能据此判断哪台服务器实际应答。`matched_addresses` 只列出命中 IP 规则的解析结果。

## 后台任务

用 `submit` 提交任务，内核立即返回任务 ID 和总数。等待结果期间可以切换节点或查询状态。IPC 和 FFI 使用相同的请求格式。

```jsonl
{"op":"submit","request_id":"check-1","concurrency":4,"requests":[{"op":"url_test","config":"home","outbound":"direct","url":"https://example.org/"},{"op":"dns_test","config":"home","host":"example.org"}]}
{"op":"poll","request_id":"check-1"}
```

- `request_id` 自定义，长度 1～128 字节，未结束的任务不能重名。
- `requests` 支持 `route_test`、`url_test`、`dns_test`、`tcp_ping`，带正文的 `http_request` 需单独提交。任务使用提交时的路由实例。
- `concurrency` 默认 8，范围 1～16。一个控制器最多同时执行 16 个子请求，最多保留 32 批共 1024 个子请求。
- `poll` 每次取走最多 16 个结果。按完成顺序返回 `items`，每项的 `index` 对应原请求下标，从 0 开始，其余字段与直接调用一致。`completed` 是累计取出的数量，`done: true` 时任务自动释放。
- 用 `{"op":"cancel","request_id":"check-1"}` 取消整批并丢弃未取出的结果。停止内核时取消所有任务。

## 嵌入式调用

使用 `cargo build --release -p proxy-ffi` 构建动态库，C 接口见 [oxrift.h](https://github.com/hajidishu/oxrift/blob/main/crates/proxy-ffi/oxrift.h)。每个进程使用一个宿主实例。

### 选择构建产物

在同一版本中下载 `oxrift.h` 和对应的库。发布文件名带平台和架构，集成时可恢复为下表的库名。

| 平台 | 下载文件 | 集成方式 |
| --- | --- | --- |
| Windows | `oxrift-ffi-windows-amd64.dll`、`oxrift-ffi-windows-arm64.dll`、`oxrift-ffi-windows-386.dll` | 重命名为 `oxrift_ffi.dll` |
| Linux GNU | `oxrift-ffi-linux-amd64.so`、`oxrift-ffi-linux-arm64.so`、`oxrift-ffi-linux-386.so`、`oxrift-ffi-linux-armv7.so`、`oxrift-ffi-linux-riscv64.so` | 选择对应架构，重命名为 `liboxrift_ffi.so` |
| macOS | `oxrift-ffi-darwin-amd64.dylib`、`oxrift-ffi-darwin-arm64.dylib` | 选择对应架构，重命名为 `liboxrift_ffi.dylib` |
| Android | `oxrift-ffi-android-arm64-v8a.so`、`oxrift-ffi-android-armeabi-v7a.so`、`oxrift-ffi-android-x86_64.so`、`oxrift-ffi-android-x86.so` | 按 ABI 放到 `app/src/main/jniLibs/<ABI>/liboxrift_ffi.so` |
| iOS | `Oxrift.xcframework.zip` | 解压后在 Xcode 中链接静态库，包含 ARM64 真机和 ARM64 模拟器切片 |

动态库要与宿主进程的架构一致。例如，在 64 位 Windows 上运行 32 位 x86 客户端时，选择 `386` 版 DLL。Linux 动态库使用 glibc，musl 静态版仅提供命令行程序。

Android 构建以 API 24 为最低目标，iOS 以 13.0 为最低目标。移动端应用负责 VPN 授权、路由和 DNS，参见[外部 TUN](#外部-tun)。

### 调用顺序

1. 调用 `oxrift_init()`，成功返回 1。
2. 按需注册平台回调并选择外部 TUN。
3. 调用 `oxrift_request(data, len)`，传入单条 JSON 的 UTF-8 字节。读取返回的字符串后调用一次 `oxrift_free`。空指针表示调用失败。
4. 发送 `stop` 后动态库仍可再次接收 `start`。每轮启动前重新指定外部 TUN。
5. 停止调用并执行 `oxrift_destroy()`，再释放回调和动态库。

### 外部 TUN

主配置仍需选择启用的 TUN。外部模式下由宿主配置地址、路由、DNS 和 VPN 授权，地址和 MTU 要与 [TUN 入站](inbounds/tun.md) 一致。

- Unix 文件描述符模式调用 `oxrift_tun(fd)`。传入非阻塞、无额外包头的 TUN 描述符，内核复制它，原描述符仍归宿主所有。
- 数据包模式调用 `oxrift_tun(-1)`。宿主用 `oxrift_packet_write` 交入完整 IPv4 或 IPv6 包，返回 1 表示入队，0 表示包无效或队列已满。用 `oxrift_packet_read` 读取回包，提供至少 MTU 大小的缓冲区，返回实际长度，0 表示暂无数据。负值表示接口不可用或参数错误。双向队列各容纳 64 个包。
- `oxrift_hooks(protect, owner)` 注册可选回调。Unix 的 `protect` 接收待连接的 Socket FD，成功返回 1，失败时内核放弃本次拨号。Android 宿主可在回调中调用 `VpnService.protect`。
- `owner` 接收来源和目标地址字符串、协议号（TCP 为 6，UDP 为 17）、包名缓冲区和容量。返回系统 UID，失败返回负数。包名按 UTF-8 写入并以零结尾。TUN 的进程分流或详细连接追踪会使用此回调。
- 回调会在内核工作线程运行，须保持有效且线程安全。回调内不要再次调用控制接口。
