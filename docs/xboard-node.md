# Oxrift 对接 Xboard 普通节点（Xboard-Node 模式）说明

本文档说明本定制分支 `custom/xboard-node` 在 Oxrift `v0.0.7`（上游提交 `48d3cb9`）基础上新增的 **Xboard 普通节点模式**（`interface: xbnode`、`mode: node`），以及增强同步、本地管理、上游同步和发布门禁。

上游来源与参考固定版本：

- Oxrift `v0.0.7`：`hajidishu/oxrift` 提交 `48d3cb913d980d700c374b053059be52d61d7efe`
- Xboard 参考：`cedar2025/Xboard` 提交 `d826a3b32f73bde24acce2a3ab033c6538ce121d`
- Xboard-Node 参考：`cedar2025/Xboard-Node` 提交 `0a29338e1f102a462363ce3527417029f89bab28`（`v1.13`）

## 1. 功能概览

### 1.1 基础版（必选）

- `xbnode` 适配器新增非机器模式 `mode: node`，与原有 `mode: machine` 并存；`v2node`、`ppanel` 和 `machine` 行为保持不变。
- 只需面板地址 `url`、全局通讯密钥 `token`（Xboard 后台 `server_token`）、一个或多个 `node_ids`；**不需要 `machine_id`，不调用机器发现接口 `/api/v2/server/machine/nodes`**。
- 复用现有 Xboard 配置解码器，并补齐 Xboard `d826a3b` 的字段差异：
  - Hysteria2 `obfs-password`（连字符）字段映射；
  - `protocol: hysteria` 归一化为 Hysteria2，强制版本 2；
  - TUIC、AnyTLS 无 `tls` 标量时强制 TLS；TUIC 仅支持 v5；
  - `cert_config` 的 `content`、`self`、`http`、`dns` 模式（`file` 模式需本地 `tls_certificates` 映射，见限制）；
  - VLESS、Shadowsocks（经典 AEAD、2022 AES）、Hysteria2、TUIC、AnyTLS、Mieru 等协议配置归一化；
  - `base_config` 的 `pull_interval` / `push_interval` 为 `0` 时回退 60 秒；
  - 原始在线 IP 上报（不带 v2node 的 `_nodeId` 后缀）。
- 拉取节点配置与用户，支持用户过期/封禁/撤销（面板过滤后下一轮替换用户表，已连接会话被取消）；原始上传/下载流量上报（节点端不乘倍率，倍率由 Xboard 侧计算）；`speed_limit`（Mbps）限速生效；原始在线 IP 与连接数上报。
- 单进程支持单机多节点：每个 `node_id` 独立配置、任务、监听、流量缓存和状态目录。
- **不限设备与精确统计**：用户 `device_limit` 为 `0`、`null` 或缺省时视为不限设备，任何 IP/计数/`alivelist` 缓存或共享设备表异常都不得拒绝客户，同时完整统计活跃 IP、在线客户数、活跃连接数与累计连接数；`device_limit > 0` 仍按额度限制。**唯一例外为上游用户数据过期保护**：当 `/user` 连续同步失败超过 `max_user_staleness`（默认 30 分钟）后，上游机制（`sources.rs`、`connections.rs`）会拒绝所有用户的新连接（含不限设备用户）。`Xboard::report_short_connections()` 保持 `false`，同一 IP 最后一条连接断开时立即从用户设备表移除该 IP，切网不遗留旧 IP 虚高。不同来源 IP 计为不同设备（同 UID + 同 IP 多连接只算 1 台设备、1 位在线客户、N 条活跃连接）。
- 节点指标 `metrics` 额外上报 `active_connections`（当前活跃会话的 `device.connections` 总和，不含已撤销用户）与 `total_connections`（成功打开会话的单调累计值）；`online[uid]` 为该用户在单节点的不同 IP 设备数。
- 密钥通过 `--api-key-stdin` 或交互隐藏输入传入配置；日志与错误信息不包含 token（reqwest 错误统一去除 URL，响应 JSON 解码错误仅报告行列，不输出原始值）。
- 本地停用/解绑能力：配置字段 `disabled_node_ids` 与 `oxriftctl disable-node` / `enable-node` / `unbind`，不依赖面板停用节点后自动停止的假定。

### 1.2 增强版能力（可选，默认开启，可配置关闭并安全降级）

| 能力 | 默认 | 关闭方式 | 降级/说明 |
| --- | --- | --- | --- |
| WebSocket 实时同步 | 开启 | `websocket: false` | 面板关闭 WS 或握手失败时自动走 HTTP 轮询；WS 返回 `Ok(false)`（面板禁用）时不触发额外刷新、不触发设备缓存失效，并按 300s 重新探测；仅当本次连接曾建立（`auth.success`，`ready == true`）后断线才触发一次 REST 补偿与设备缓存失效；WS 健康持续满 120s 才把重连退避重置为 2s，避免立即断开导致 2s 重连风暴 |
| 握手周期设置 | 自动 | 面板不下发即忽略 | 按 `node_id` 隔离解析 `/api/v2/server/handshake` 的 `settings.pull_interval/push_interval`；合法范围 1..=86400 秒且做 `Instant::checked_add` 检查；`0`、省略 `settings`（`null`）或空数组清除该节点先前覆盖，异常类型/负数/超界/非空数组仅 `log::warn!` 并忽略，不中止 WS；机器模式完全忽略 `settings`；周期变化强制跳过 ETag 避免 304 吞掉变更，且仅在 `/config` GET 成功后才清除变更标记（失败时保留，下次重试仍跳过 ETag） |
| 跨节点设备限制/IP 去重 | 开启 | `device_sync: false` | 同进程内指向同一面板 URL 的所有 node 模式节点共享生产 `SharedDeviceTracker`（位于 `proxy-core`），分离 `active`（严格并发上限 `active.len() < limit`）与 `recent`（300s 最近活跃窗口）。`alivelist` 缓存恰好等于/低于上限（`total <= limit`，非严格超限）时，仅对 `recent` 中非活跃的同 IP 给予空闲重连豁免；新 IP 或 `total > limit` 仍拒绝。收到 WS `sync.devices`、`auth.success`、离线清除成功或 WS 断线补偿会使该节点 `alivelist` 缓存失效，且失效标记仅在请求成功后清除（失败时恢复，下次重试仍绕过 TTL）；`alivelist` 按节点粒度加锁，节点间互不阻塞；面板不支持时记录警告并保留本地限制 |
| 节点状态与运行指标上报 | 开启 | `metrics: false` | 使用普通节点可用接口 `POST /api/v2/server/report` 的 `status`/`metrics` 字段（不是机器模式 `machine/status`）；`status` 可省略，`metrics` 始终携带 `uptime`、`active_users`、`total_users`、`active_connections`、`total_connections`、`kernel_status`。即使系统采样失败（如 macOS）也上报 `metrics`（`status` 省略）；`kernel_status` 严格由实际监听任务存活状态决定（运行中的监听任务仍在运行即为 `true`），`/config` 拉取失败（如 502/超时/解码错误）、304 或新配置应用失败但旧监听仍存活继续服务时不改变健康状态、不清空在线；首次绑定失败（拿到有效 `push_interval` 后仍启动上报循环）或监听任务真正退出/panic 时立即识别为不健康并上报 `kernel_status=false` 与空在线 |

增强版能力区分：**基础版**（配置/用户/流量/在线 IP/限速/多节点）为必选；WS、全局设备数同步、节点指标为可选，均支持面板或本地关闭后的轮询/本地限制降级。

WebSocket 协议按 Xboard-Node node 模式实现：

- 握手：`POST /api/v2/server/handshake`，JSON body `{token, node_id}`；
- 连接：`GET ws_url?token=...&node_id=...`（不带 `machine_id`）；
- 鉴权确认：严格要求 `auth.success` 的 `data.node_id == 当前节点 ID`（缺失或不匹配均拒绝连接并回退轮询）；
- 事件：`sync.config`、`sync.users`、`sync.user.delta`、`sync.nodes`、`sync.devices` 作为唤醒信号触发一次带鉴权的 REST 同步（复用 Oxrift 现有机器模式的安全模型：实际状态始终由严格解码的 REST 响应应用）；`ping` 回 `pong`；
- 重连：失败指数退避（2s→60s，仅在 `ready == true` 且持续健康 ≥120s 后重置为 2s），面板 WS 关闭（`Ok(false)`）时每 300 秒重新探测；`node_task`/`ws_task` 异常退出会记录 `log::error!`，WS 任务异常退出会触发一次 `refresh` 并继续 REST 轮询。
- **WS 设备联动的边界**：本实现**未实现** WS `report.devices` 上报，也**未解析** `sync.devices` 中的 IP 集合；当前 `sync.devices` 仅触发 HTTP `/api/v1/server/UniProxy/alivelist` 立即刷新缓存。在线设备的增删与离线清除由 HTTP `/api/v2/server/report` 的 `alive: {uid: [...]}` / `alive: {uid: []}` 承担；此外，Xboard 面板侧在节点 WS 认证 `authenticateNode` 时会调用 `clearAllNodeDevices` 清空该节点的设备缓存，因此在 WS 重连后到下一次 HTTP `alive` 上报前，面板显示的设备数会短暂偏低。真实 Xboard Redis/WS 设备联动仍未验证，不伪造 WS 设备事件。

## 2. 配置说明

`oxrift.yaml` 示例：

```yaml
schema_version: 2
remote_configs:
  xboard_node:                 # 绑定名，自定义
    interface: xbnode
    mode: node                 # 普通节点模式；机器模式仍为 mode: machine + machine_id
    url: https://panel.example.com
    token: "Xboard 后台的 server_token"
    node_ids: [12, 13]         # 一个或多个节点 ID
    # 以下均为可选
    max_user_staleness: "30m"  # 默认 30m
    tls_certificates:          # 按节点 ID 指定本地证书文件（相对 oxrift.yaml 目录）
      "12":
        certificate_file: "./certs/node12/fullchain.pem"
        private_key_file: "./certs/node12/privkey.pem"
    disabled_node_ids: [13]    # 本地停用某些节点（不监听、不拉取、不上报）
    websocket: true            # 增强版 WS，默认 true
    metrics: true              # 增强版状态/指标上报，默认 true
    device_sync: true          # 增强版面板全局设备数同步，默认 true
```

约束：

- `mode: node` 不允许出现 `machine_id` 或未知字段；`node_ids` 必须非空、正整数且不重复；`disabled_node_ids` 必须是 `node_ids` 的子集且不重复；`tls_certificates` 的键必须是已分配节点 ID。
- `token` 支持字面量，也支持 `SecretValue` 引用（`env` / `file`）：
  ```yaml
  token:
    env: XBOARD_NODE_TOKEN
  ```
- 多面板/多节点：不同绑定可使用相同 `node_id`；同一绑定内重复的 `(url, node_id)` 会被拒绝。每个节点独立生成绑定名 `xbnode/<绑定名>/<node_id>` 的状态、流量日志与证书目录。

### 2.1 密钥安全

- 一键安装支持 `--api-key` 或环境变量 `OXRIFT_API_KEY`；未提供时在交互终端用隐藏输入（不回显）读取。脚本通过 stdin 将密钥传给 `oxrift config add --api-key-stdin`，不把密钥放入进程参数。
- 配置文件建议权限 `0600`（安装脚本在 systemd 模式会设置 `/etc/oxrift` 为 `0700`、配置为 `0600`）。
- 程序日志不打印 token 或密钥：HTTP 错误不包含 URL/query；节点配置 JSON 解码错误只报告行列信息；新增调试/警告日志只记录绑定名、节点 ID 和错误类别。
- **全局 `server_token` 权限范围**：Xboard 普通节点接口使用后台全局设置 `server_token`，不是按节点独立的密钥。任何持有该密钥的人可配合任意 `node_id` 拉取可达节点的配置/用户并上报流量与在线信息。请使用高强度随机值、限制面板入口访问并定期轮换；如需按节点收窄权限，需要在 Xboard 侧另行扩展。
- **面板停用节点的局限**：Xboard `d826a3b` 的普通节点鉴权路径（`Server` / `ServerV2` 的全局 token 分支）不检查节点 `enabled`，面板停用节点后仍会返回该节点配置。因此不要假定“面板停用即节点停止”。本定制提供本地控制：
  - 配置 `disabled_node_ids`；
  - `oxriftctl disable-node <绑定名> <节点ID>` / `enable-node <绑定名> <节点ID>`；
  - `oxriftctl unbind <绑定名>` 删除整个面板绑定。
  `disable-node`/`enable-node`/`unbind` 会先自动备份，再重写配置并重启服务（本地演练模式跳过 systemctl）。

## 3. 安装、升级、备份、回滚与解绑

### 3.1 一键安装（Xboard 普通节点）

```bash
# 交互隐藏输入密钥（推荐）
bash scripts/install.sh --interface xbnode --api-host 'https://panel.example.com' --node-id '12,13'

# 或显式传入（自动化场景）
OXRIFT_API_KEY='面板全局 server_token' \
  bash scripts/install.sh --interface xbnode --api-host 'https://panel.example.com' --node-id '12,13'

# 或 --api-key（注意会出现在 shell 历史/进程参数中，交互场景优先隐藏输入）
bash scripts/install.sh --interface xbnode --api-host 'https://panel.example.com' --node-id '12,13' --api-key '面板全局 server_token'
```

- `xbnode --node-id` 为普通节点模式（支持逗号分隔多 ID）；原有 `xbnode --machine-id 7` 仍为机器模式。
- 默认定制发布源对齐个人 Fork `https://github.com/peter2186668355/YQnode`（可用 `--repository <URL>` 或环境变量 `OXRIFT_REPOSITORY` 覆盖，支持本地 `file://` 发布目录与本地 tarball 内的 `install.sh`）；未传版本时从该发布源查询最新定制版本。脚本会**拒绝安装不带 `-xb.N` 后缀的非定制版本**，并**拒绝从官方上游 `https://github.com/hajidishu/oxrift` 回落下载原版二进制**，避免误装原版或覆盖定制版。
- 如确需临时安装原版，必须显式设置 `OXRIFT_ALLOW_UPSTREAM=1`；不建议在已安装定制版的机器上这样做。
- 本地 `file://` 发布源与非 Linux systemd 环境可使用练习模式：设置 `OXRIFT_ROOT=/tmp/oxrift-root`，脚本会把安装路径映射到该根目录下并跳过 root/systemd 要求（用于本地演练，真实部署仍使用默认 `/etc/oxrift`、`/usr/local/bin` 与 systemd）。

### 3.2 升级、备份与回滚

- 升级：重复执行安装命令并指定/发现新的 `vX.Y.Z-xb.N` 版本；或 `oxriftctl update [vX.Y.Z-xb.N]`。安装前若已存在配置/程序，会先自动备份到 `/etc/oxrift/backups/<UTC时间>-pre-install-XXXXXX/`。
- 手动备份：`oxriftctl backup`，保存 `oxrift.yaml`（含所有面板绑定、节点列表、`disabled_node_ids`、`tls_certificates` 路径）、`oxrift` 二进制、`oxriftctl`、systemd unit 与版本信息；备份不包含私钥文件本体（配置中仅保留路径）。
- 回滚：`oxriftctl rollback [备份目录名]`，默认选择最近一份备份，恢复配置、二进制、管理脚本与 unit。回滚会先把备份中的 `oxrift.yaml` 与 `oxrift` 暂存到临时文件，并用暂存的内核执行 `check --config` 预校验；预校验失败时报错并清理临时文件，不覆盖线上配置与二进制。回滚前请确认目标备份。
- 重启健康检查与自动回滚：`restart_service()` 在非本地模式执行 `systemctl restart` 后先做一次 `is-active` 检查，等待 2 秒再复检一次，以捕获立即/短延迟启动崩溃。`restore_backup()` 对所有关键步骤（暂存、`cp`/`install`/`mv` 覆盖、`systemctl daemon-reload` 与末尾 `restart_service`）均显式检查返回码（`|| return 1`），任意失败立即返回非 0 且绝不输出“已回滚到备份”或“已自动恢复备份”。安装或升级后如重启/检查失败且存在升级前备份，脚本会自动调用 `restore_backup` 恢复旧配置/二进制/管理脚本/unit，并以非零退出码输出已恢复备份路径；若自动回滚（含回滚后重启）也失败，则明确输出“自动回滚失败，请人工检查服务状态并执行：oxriftctl rollback <备份名>”并以非 0 退出。本地演练模式可用 `OXRIFT_DRILL_FAIL_RESTART=1` 模拟升级重启失败，叠加 `OXRIFT_DRILL_FAIL_ROLLBACK_RESTART=1` 模拟回滚重启也失败。注意 systemd unit 使用 `Type=exec`，仍无法保证捕获更晚发生的异步运行时故障（如运行数分钟后崩溃，需依赖 systemd `Restart=on-failure` 与监控）。
- 并发锁：`edit`、`backup`、`rollback`、`disable-node`、`enable-node`、`unbind`、`uninstall`（非阻塞 `flock -n 9`）与主安装流程统一使用 `acquire_lock()`（`mkdir -p` 锁目录、`exec 9>`、存在 `flock` 时加锁），避免并发修改配置/备份。`disable-node`、`enable-node`、`unbind` 在修改配置前执行 `backup_state`，若备份失败立即中止操作（不修改配置、不打印空路径）。
- 卸载：`oxriftctl uninstall`（1 取消、2 卸载保留配置/备份和缓存、3 删除整个配置目录）；保留配置时挂载的 `/etc/oxrift` 与备份目录仍在，可用于恢复。

### 3.3 本地停用与解绑命令

```bash
oxriftctl backup
oxriftctl disable-node xboard_node 13   # 本地停用节点 13
oxriftctl enable-node  xboard_node 13   # 本地恢复节点 13
oxriftctl unbind       xboard_node      # 解绑整个面板
oxriftctl rollback                      # 回滚到上一份备份
```

对应的底层命令（需要 `--config`）：

```bash
oxrift config disable-node --config /etc/oxrift/oxrift.yaml --binding xboard_node --node-id 13
oxrift config enable-node  --config /etc/oxrift/oxrift.yaml --binding xboard_node --node-id 13
oxrift config unbind       --config /etc/oxrift/oxrift.yaml --name xboard_node
```

`disable-node` / `enable-node` / `unbind` 使用 YAML 解析后规范化重写，会保留全部字段但不保证保留注释；执行前请先备份。

**流量批次残留提醒（人工对账边界）**：只读命令 `oxriftctl traffic-status`，以及 `status`/`check`/`backup`，都会扫描 `$config_dir/.oxrift-cache/traffic/` 下所有 `.unconfirmed.json`（结果不明批次）与 `.ready.json`（待发批次），输出数量、完整路径与人工对账提示；`disable-node` 与 `unbind` 在重启服务（使旧进程退出并将内存中的最后一周期流量落盘为 `.ready.json`）**之后**执行 `print_traffic_residue`（重启失败时退出前也会执行），确保停服/重启期间新落盘的批次不会被漏报。脚本**绝不自动删除或重放**这些批次，尤其严禁盲目重放 `.unconfirmed.json`（可能重复计费）。停用/解绑后请人工核对文件内容与面板流量，再决定保留、迁移或人工处理；残留文件会一直在原路径，直到你人工处置。

### 3.4 管理脚本帮助

```text
oxriftctl [edit|start|stop|restart|status|log|enable|disable|check|version|update [vX.Y.Z-xb.N]|backup|rollback [备份名]|traffic-status|disable-node 绑定 节点ID|enable-node 绑定 节点ID|unbind 绑定|uninstall]
```

## 4. 协议配置与不支持项（明确报错）

支持的协议与归一化：

- **VLESS**：`tls=0/1/2`，`flow`（`xtls-rprx-vision`），`decryption` 交给 `EncryptionProfile::inbound`（格式与 Xboard 实际值仍需真实环境联调确认，见未验证项）；TLS 1 使用 `cert_config`；REALITY 使用 `tls_settings` 并自动补全目标端口/`target`。
- **Shadowsocks**：经典 AEAD（`aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`）和 2022 AES（`2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`，需要 `server_key`）。
- **Hysteria2**：Xboard `protocol: hysteria` + `version: 2`，`obfs: salamander` + `obfs-password`；缺失版本或版本 1 报错。
- **AnyTLS**：强制 TLS，`padding_scheme` 支持字符串或字符串数组。
- **TUIC**：仅 v5，强制 TLS；`congestion_control` 支持 cubic/bbr/new_reno（不支持的值报错）。
- **Mieru**：`transport` TCP/UDP 归一化；非空 `traffic_pattern` 明确报错。
- **Trojan / VMess**：沿用原 `xbnode` 解码逻辑；Trojan 默认要求 TLS。

**不开发高级路由、DNS、Geo（geodata）策略**；以下不支持项遇到时明确报错，不静默忽略或降级：

- 旧 Xboard `routes`、`custom_outbounds`、`custom_routes`、`custom_route_rules` 除 `null`、`[]` 外也兼容 PHP 空数组序列化为空对象 `{}`；任一非空 → 报错（提示使用 Oxrift 原生的 `oxrift_routing`，而 Xboard `d826a3b` 不会下发它）。`mode: machine` 保持上游兼容行为，不启用 node 模式的严格未知字段校验；
- ECH（`tls_settings.ech.enabled=true` 或 `ech=true`）→ 报错；
- PROXY protocol（顶层 `accept_proxy_protocol` 或 `networkSettings.acceptProxyProtocol`）→ 报错；
- TCP 头部混淆（`networkSettings.header.type` 非空/非 none）→ 报错；
- Shadowsocks 插件/插件选项（`plugin` 非空/非 none 或 `plugin_opts` 非空）→ 报错；
- 旧字段 `auto_tls`、`domain`、`kernel_type`、`kernel_log_level` 非空 → 报错；
- 任意未知顶层字段（如未来新增的 Xboard 策略字段）→ 报错 `unsupported Xboard node config field ...`；
- 证书：`cert_config.cert_mode=file/none` 而无本地 `tls_certificates` → 报错；`cert_config.cert_file/key_file` 不会被读取（安全边界，需用本地 `tls_certificates`）→ 报错；每节点 `cert_config.http_port` 非 0 → 报错（ACME HTTP-01 端口使用全局 `acme.http_01` 配置）；
- `multiplex` 的 `brutal.enabled=true`、`max_connections` 非空、未知协议、未知嵌套字段（`multiplex`/`brutal`）以及 `min_streams` 在 `mode: node` 下严格报错（其中 `min_streams` 明确返回 `Xboard multiplex.min_streams is not supported`）；`mode: machine` 保持与上游 `v0.0.7` 一致的宽松兼容（忽略未知嵌套字段与 `min_streams`）；支持的协议为 `h2mux`、`smux`、`yamux`（缺省沿用全部）；
- 不支持的 Shadowsocks cipher、Hysteria 非 v2、TUIC 非 v5、未知传输/安全组合等由核心解码器报错。

## 5. 上游同步、定制隔离与发布自动化

### 5.1 定制隔离

- 定制改动集中在独立提交与文件中，主要路径：
  - `crates/proxy-config/src/schema.rs`、`load.rs`、`panel_edit.rs`：`mode: node` 绑定、校验、配置编辑与本地停用/解绑；
  - `crates/panel-adapters/src/xbnode.rs`、`xbnode/config.rs`、`xbnode/websocket.rs`：node 鉴权、状态指标、设备数、WS 节点协议与严格字段校验；
  - `apps/proxy/src/runtime/managed/xbnode/node.rs`、`xbnode.rs`、`sources.rs`、`managed.rs`、`reporting.rs`：多节点运行时、共享设备表、状态上报；
  - `apps/proxy/src/config_command.rs`、`apps/proxy/build.rs`、`apps/proxy/src/main.rs`：CLI 与 `-xb.N` 版本注入；
  - `scripts/install.sh`、`scripts/sync-upstream.sh`、`scripts/build-release.sh`、`scripts/package-release.sh`；
  - `.github/workflows/xboard-sync.yml`；
  - `docs/xboard-node.md`；
  - 测试：`crates/proxy-config/tests/node_mode.rs`、`crates/panel-adapters/src/xbnode/config.rs` 内联测试、`crates/panel-adapters/tests/xboard_node.rs`、`crates/proxy-core/tests/users_devices.rs`、`apps/proxy/tests/xboard_node_runtime.rs`；
  - `patches/`：`main` 到定制分支的补丁（见该目录 README）。
- 上游同步时脚本会检查这些定制标记仍存在；若缺失则中止合并并提示人工处理。

### 5.2 本地同步脚本

```bash
# 检测官方稳定版 tag（vX.Y.Z），合并到当前定制分支，运行测试、构建并打包
bash scripts/sync-upstream.sh

# 指定版本/修订号或本地模拟上游仓库
bash scripts/sync-upstream.sh --upstream-repo /tmp/fake-upstream --upstream-ref v0.0.8 --revision 1

# 仅合并并输出版本（CI 用）
bash scripts/sync-upstream.sh --merge-only --version-out version.env
```

行为与门禁：

1. 只在工作区干净时执行；检测官方稳定 tag（`^v[0-9]+\.[0-9]+\.[0-9]+$`，排除 rc/beta/自定义后缀）；解析顺序为 `--upstream-repo` → `--upstream-url` → 本地 git remote（默认 `upstream`，可通过 `--upstream-remote` / `OXRIFT_UPSTREAM_REMOTE` 覆盖，**绝不回退到 `origin`**）→ 官方地址 `https://github.com/hajidishu/oxrift`。当本地仓库 `origin` 指向 `peter2186668355/YQnode`、`upstream` 指向 `hajidishu/oxrift` 时，脚本自动从 `upstream` 拉取官方稳定版。
2. 执行 `git merge --no-ff --no-commit` 合并上游 tag；发生冲突时立即 `git merge --abort`，列出冲突文件，以退出码 10 中止，**不生成任何定制包**，并提示人工处理。
3. 合并后校验定制改动标记；缺失则回退合并、退出码 11。
4. 合并前记录 `BASE_COMMIT=$(git rev-parse HEAD)` 与 `UPSTREAM_COMMIT=<合并目标提交>`，读取工作区 `Cargo.toml` 版本，默认取该版本下一个未使用的 `-xb.N`（或 `--revision` 指定）；`--version-out` 输出 `BASE_VERSION`、`CUSTOM_VERSION`、`CUSTOM_TAG`、`UPSTREAM_TAG`、`BASE_COMMIT`、`UPSTREAM_COMMIT`。
5. 运行回归测试（默认 `cargo test --locked --workspace`，可用 `OXRIFT_SYNC_TEST_CMD` 覆盖）；失败退出码 20，不打包；若本次运行创建了上游合并提交，会在 stderr 提示可运行 `git reset --hard HEAD~1` 回退或修复后重试。
6. 调用 `scripts/build-release.sh` 构建当前主机目标（CI 中按 Linux AMD64/ARM64 分别构建）；失败退出码 21，不打包；同样在创建过合并提交时提示 `git reset --hard HEAD~1` 回退或修复后重试。
7. 只有上述全部通过，才调用 `scripts/package-release.sh` 生成带 `-xb.N` 后缀的 tar.gz 包、`VERSION`、分平台 `SHA256SUMS.<platform>`、汇总 `SHA256SUMS`（覆盖所有 `oxrift-<platform>` 二进制、`packages/oxrift-xboard-<version>-<platform>.tar.gz` 与 `install.sh`，可直接 `sha256sum -c SHA256SUMS`）、`release-manifest.json` 并放在 `dist/`（默认 `dist/`，可 `--out-dir` 覆盖）。
8. 脚本**不执行 git push、不创建远程、不创建 GitHub Release、不上传制品、不部署**。

### 5.3 GitHub Actions 配置与全仓库工作流触发隔离

全仓库 `.github/workflows/` 触发矩阵（推送 `custom/xboard-node` 到公开 Fork `peter2186668355/YQnode` 时）：

| 工作流 | 推送 `custom/xboard-node` 是否触发 | 权限与行为 | 发布 Release / 打 Tag / 写上游风险 |
| --- | --- | --- | --- |
| `.github/workflows/build.yml`（上游继承） | **不触发**（仅监听 `branches: [main]` 与数字标签 `v[0-9]+.[0-9]+.[0-9]+`，不匹配 `custom/xboard-node` 或 `-xb.N` 标签） | 仅在 `main`、官方数字标签、PR 或手动触发运行 | 无（`release` job 仅在推送官方数字标签时执行，不写上游） |
| `.github/workflows/docs.yml`（上游继承） | **不触发**（仅监听 `branches: [main]` 的文档变更） | `deploy` 仅在 `refs/heads/main` 且非 PR 时执行 | 无 |
| `.github/workflows/xboard-sync.yml`（定制） | **触发**（只读校验） | 顶层 `permissions: contents: read`；执行上游 merge-only 同步、双架构 `cargo test --locked --workspace`、Linux AMD64/ARM64 release 构建并上传 workflow artifact | **无**（不 push、不打 tag、不发布 Release、不写上游；公开仓库 `ubuntu-22.04` / `ubuntu-22.04-arm` 均属 GitHub 免费标准 runner） |

`.github/workflows/xboard-sync.yml` 设计与 `main` 纯净原则：

- **`main` 保持纯净与 `schedule` 取舍**：Fork 优先保持 `main` 与官方 `hajidishu/oxrift` 纯净对齐，**严禁为了激活 `schedule` 定时触发而向 `main` 合入定制工作流**。GitHub Actions 仅在仓库默认分支上触发 `schedule`；在 `main` 仍为默认分支期间，通过 `push` 到 `custom/xboard-node` 或在 `custom/xboard-node` 上手动执行 `workflow_dispatch` 触发校验。如需更改默认分支以启用每周定时任务，或增加写权限，必须先上报并经维护者明确批准。三个 job 的 `actions/checkout` 均显式处理定时触发分支检出（`ref: ${{ github.event_name == 'schedule' && 'custom/xboard-node' || '' }}`）。
- **`linux-amd64`（`ubuntu-22.04`）与 `linux-arm64`（`ubuntu-22.04-arm`）**：分别运行 `sync-upstream.sh --merge-only`、完整 **`cargo test --locked --workspace`**（双架构均执行全量回归测试）及 `scripts/build-release.sh`（glibc 2.35 承诺与上游 `build.yml` 一致）；`workflow_dispatch` 输入通过 step `env`（`INPUT_UPSTREAM_REF`/`INPUT_REVISION`）传递，所有 `run:` 脚本内均不含 `${{ ... }}`；`version.env`（含 `UPSTREAM_TAG`、`BASE_COMMIT`、`UPSTREAM_COMMIT`）复制到 `dist/version.env` 随平台 artifact 上传。
- **`release-gate`（`needs: [linux-amd64, linux-arm64]`）**：仅当双架构测试与构建全部成功时执行，校验两端 `VERSION`、`UPSTREAM_TAG`、`UPSTREAM_COMMIT`、`BASE_COMMIT` 四项一致且 `HEAD == BASE_COMMIT`，在干净检出中重建同一上游合并提交并校验 `refs/tags/$upstream_tag^{commit} == UPSTREAM_COMMIT`，再运行 `package-release.sh --require-linux` 生成定制发布包并在上传前执行 `sha256sum -c SHA256SUMS`。
- **只读门禁**：`push` 与 `workflow_dispatch` 均默认**不发布 Release、不打 Tag、不 push、不部署**；维护者人工复核 workflow artifact 后再决定是否手动发布。

## 6. 测试与验证方式

本地要求：Rust 1.92+（本机使用 1.99.0 工具链，需 `cmake` 与 C/C++ 工具链编译 `aws-lc-sys`；本机将 cmake 安装到临时目录，不修改系统配置）。

```bash
# 配置、校验、本地停用/解绑
cargo test --locked -p proxy-config

# 协议解码/错误策略拒绝 + Xboard mock 面板（鉴权 query/body、无 machine_id、ETag/304、
# 流量/原始 IP/在线数、alivelist、status/metrics、handshake settings、WS 事件/pong/断线回退）
cargo test --locked -p panel-adapters

# 用户过期/封禁撤销、限速、本地与跨节点共享设备去重
cargo test --locked -p proxy-core --test users_devices

# 端到端运行时（mock Xboard 轮询、WS 关闭回退、单机多节点独立监听、本地停用节点过滤）
cargo test --locked -p oxrift --test xboard_node_runtime

# 全工作区回归
cargo test --locked --workspace

# 本地安装/升级/备份/回滚与上游同步演练脚本（见 scripts/drills/）
```

本地模拟面板（mock Xboard 服务）：

- Rust 测试内置了本地 mock HTTP/WebSocket 面板（监听 `127.0.0.1:0`，不连接任何外部面板/VPS），覆盖：
  - 节点配置/用户接口的 `token` + `node_id` 鉴权（GET query / POST JSON body / WS query），断言不含 `machine_id`；
  - ETag/304、流量原始字节不乘倍率、在线 IP 原始格式（无 `_nodeId` 后缀）、`online` 连接数；
  - `/api/v1/server/UniProxy/alivelist` 全局设备数；
  - `/api/v2/server/report` 的 `status`/`metrics` 载荷字段；
  - handshake 返回 `settings` 时覆盖节点周期；WS `auth.success`、`ping/pong`、`sync.config/users/user.delta/nodes` 触发；WS 关闭时 `watch_node` 返回 `false` 并以 HTTP 轮询运行；
  - 错误配置（路由/自定义出站/ECH/PROXY/插件/未知字段等）返回明确错误；
  - 多个 `node_ids` 的独立配置/监听与 `disabled_node_ids` 过滤。
- 演练脚本与结果日志不提交到仓库（写在 `.local/` 或 `/tmp/`）。

本地安装/升级/备份/回滚演练：

```bash
bash scripts/drills/install_drill.sh
```

脚本在临时根目录（`OXRIFT_ROOT`）中以本地 `file://` 发布目录演练：发布目录由 `scripts/build-release.sh` + `scripts/package-release.sh` 实际生成（使用 packager 产出的汇总 `SHA256SUMS` 并先做 `sha256sum -c` 校验，不再手工生成摘要），覆盖 node 模式隐藏/环境密钥安装、保留已有配置的升级、备份、回滚恢复配置与程序、损坏备份的回滚预校验不覆盖线上文件、管理脚本停用/启用/解绑/更新以及拒绝非 `-xb.N` 原版版本。演练产物和日志位于临时目录，不写系统目录。

上游同步成功/冲突演练：

```bash
bash scripts/drills/upstream_sync_drill.sh
```

脚本在临时 git 仓库中模拟官方上游稳定 tag（`v0.0.8`）：非冲突改动 → 同步成功并打包 `0.0.8-xb.1`，断言 `dist/SHA256SUMS` 存在且 `sha256sum -c` 通过；冲突改动 → 退出码 10、列出冲突文件、不生成包；测试失败 → 退出码 20、不生成包并提示 `git reset --hard HEAD~1`；构建失败 → 退出码 21、不生成包并提示同样回退方式。不访问真实远端，不 push。

### 6.1 本地真实代理连接与在线客户数/设备实测对照

测试使用全回环 `127.0.0.1` / `::1`：真实 VLESS TCP（`tls: 0`）监听 + 本地 TCP echo 后端 + 本地 mock Xboard 面板；断言来自 mock 记录的实际 `POST /api/v2/server/report` payload。

| 场景 | 预期 | 实测 payload（测试断言） | 面板字段与限制 |
| --- | --- | --- | --- |
| 已下发未连接（3 用户：`device_limit` 为 `null`、缺省、`1`） | `total_users=3`、`active_users=0`、`active_connections=0`、`total_connections=0`、`kernel_status=true`、无 `alive` 数据 | `metrics={total_users:3, active_users:0, active_connections:0, total_connections:0, kernel_status:true}`；online 上报 `alive={}`、`online={}`；无 `traffic` 上报 | `active_users`/`total_users` 写入 `SERVER_<TYPE>_METRICS`（TTL `max(300, push*3)`）；`SERVER_<TYPE>_ONLINE_USER` 只在收到非空 `traffic` 时更新 |
| 同 UID 同 IP 2 条并发连接 | 1 台设备、1 位在线客户、2 条活跃连接 | `alive={"7":["127.0.0.1"]}`、`online={"7":1}`；`metrics={active_users:1, active_connections:2, total_connections:2}` | `alive` 原始 IP 写入 `DeviceStateService` `user_devices:<uid>`（`{nodeId}:{ip}`，TTL 300s）；`online[uid]` 写入 `USER_ONLINE_CONN_<type>_<nodeId>` 缓存 |
| 同 UID 同时 2 个 IP（IPv4 + IPv6）共 3 条连接 | 2 台设备、1 位在线客户、3 条活跃连接 | 核心测试与端到端双栈回环测试（`listen_ip: "::"`，同时从 `127.0.0.1` 与 `::1` 建立真实 VLESS 会话）：`alive={"7":["127.0.0.1","::1"]}`、`online={"7":2}`、`active_users=1`、`active_connections=3`；关闭 `127.0.0.1` 最后连接后立即仅剩 `["::1"]` | 不同来源 IP 算不同设备；同 IP 多连接不重复计设备 |
| 两 UID 共用同 1 个 IP | 2 位在线客户，各自 1 台设备 | `alive={"7":["127.0.0.1"],"8":["127.0.0.1"]}`、`online={"7":1,"8":1}`；`metrics={active_users:2, active_connections:3, total_connections:3}` | 按 `{nodeId}:{ip}` 存储但按 `uid` 独立统计；`DeviceStateService` 按 IP 全局去重 |
| 建连但无应用流量（VLESS 握手完成、未发送数据） | 仍计为活跃在线；不伪造 `traffic` | `active_users/active_connections` 正常增长；测试断言报告中不存在 `traffic` 字段 | 面板 `Server->online`（`SERVER_<TYPE>_ONLINE_USER`）需真实 traffic 才更新，属面板侧限制 |
| 单 IP 最后一条连接断开 | 立即移除该 IP；下一上报周期在线归零 | `alive={"7":[],"8":[]}`、`online={"7":0,"8":0}`；`metrics={active_users:0, active_connections:0}`（`total_connections` 保留累计值） | `Xboard::report_short_connections()==false` 使本地立即移除；`alive: []` 让面板清除该节点对应用户设备 |
| 切网（IP A 断开、IP B 建连） | 仅剩 IP B，无旧 IP A 虚高 | 核心测试：IP A 最后连接断开后 `online()` 仅返回 `[ipB]` | `DeviceStateService::setDevices` 每次先移除该节点旧记录再写入 |
| 禁用/撤销用户（从 `/user` 移除） | 关闭现有会话并在下一上报周期归零 | 核心测试会话 `cancel()` 被触发；运行时测试 `online` 清除为 `{"7":0}`、`alive={"7":[]}`、`active_users=0`、`active_connections=0`、`total_users=1` | Xboard `/user` 过滤过期/封禁/超流量用户；Oxrift 替换用户表并取消已连接会话 |
| WS 断开/面板禁用回退 REST 轮询 | 上报继续正常；`Ok(false)` 不触发额外刷新 | 运行时测试 `handshake.websocket.enabled=false`，`handshake >= 1`、轮询继续产生 config/user/report；未收 WS 时仍完整上报 metrics/online | 面板 WS 关闭时 300s 重新探测；真实 Xboard Workerman/Redis WS 未本地验证 |
| 单机双节点（同 UID 同 IP 分别连节点 12、13） | 两端均上报原始 IP，无 `_nodeId` 后缀 | 节点 12 与 13 的 `online` 均断言 `alive={"7":["127.0.0.1"]}`、`online={"7":1}` | 面板按 `{nodeId}:{ip}` 存储并按 IP 去重；`_nodeId` 后缀会破坏去重，本实现不添加 |
| `device_limit=0`/`null`/缺省 + `alivelist` 500 或已满 | 不拒连且完整统计 | 运行时测试 `device_limit:null` 与缺省用户均成功建连；mock `alivelist` 500 时仍上报正确 `active_users/active_connections/total_connections`；核心测试 0 限额多 IP/多连接不被拒 | 仅当存在 `device_limit>0` 用户时才拉取 `alivelist`；不限设备用户永不进入设备额度判定 |

### 6.2 `device_limit = 1` + `alivelist == 1` 四场景（H1）

| 场景 | 预期 | 实测结果 |
| --- | --- | --- |
| 同 IP 空闲断开后重连（同节点、以及同进程第二节点） | 允许（`recent` 300s 内且 `alivelist total <= limit`） | `h1_same_ip_idle_reconnect_allowed_on_same_and_second_node` 通过 |
| 真正第二台设备（活跃期间不同 IP，或 `alivelist==1` 且不在 `recent` 的不同 IP） | 拒绝 | `h1_true_second_device_rejected` 通过 |
| 原设备离线 + 换网/换 IP，`alivelist` 仍滞留 1；离线清除后变为 0 | 滞留期间拒绝；清除为 0 后成功 | `h1_offline_switch_ip_rejected_until_panel_clears` 通过 |
| 跨进程换节点（新 `Users` + 新 `SharedDeviceTracker`，`alivelist==1`） | 在面板 `alivelist` 降为 0 前拒绝 | `h1_cross_process_reconnect_rejected_until_alivelist_clears` 通过；这是协议边界，不宣称同进程去重解决跨进程 |

### 6.3 Xboard `d826a3b` 面板 6 个展示/缓存口径（源码举证）

| 口径 | 面板展示字段/缓存 | 计算与 TTL | Xboard 源码（固定提交 `d826a3b`） | 限制 |
| --- | --- | --- | --- | --- |
| 1 | `metrics.active_users` | 单节点当前去重活跃 UID 数；`SERVER_<TYPE>_METRICS` 缓存 TTL `max(300, push*3)`；读取端使用 `parent_id ?: id` | `app/Services/ServerService.php:218-249`（`updateMetrics`）；`app/Models/Server.php:524-533`（`metrics` accessor） | 仅单节点口径，子节点显示父节点缓存；不能把各节点 `active_users` 简单相加当全站唯一人数 |
| 2 | `metrics.total_users` | 单节点已同步可用用户数；同上缓存；读取端使用 `parent_id ?: id` | `app/Services/ServerService.php:224-230` | 面板过期/封禁用户会被 `/user` 过滤；子节点显示父节点缓存 |
| 3 | `metrics.active_connections` 与 `online[uid]` | 前者为节点活跃连接总数，经 `Server->online_conn` 读取 `metrics['active_connections']`（读取端使用 `parent_id ?: id`）；后者为单节点每 UID 不同 IP 设备数，缓存 `USER_ONLINE_CONN_<type>_<nodeId>_<uid>`，TTL `max(300, push*3)` | `app/Models/Server.php:538-545`；`app/Services/ServerService.php:158-169` | 连接数≠设备数≠在线客户数；子节点读取父节点指标缓存 |
| 4 | `alive[uid]` → `online_count` / `online_devices` | `DeviceStateService` Redis `user_devices:<uid>`，字段 `{nodeId}:{ip}`，TTL 300s；`getDeviceCount` 按 IP 全局去重；写入 `User.online_count`；`StatController::online_devices` 统计 `User::where('t','>=',time()-600)->sum('online_count')` | `app/Services/DeviceStateService.php:11-12,28-48,113-126,199-204`；`app/Http/Controllers/V2/Admin/StatController.php:31-34,86-87` | 面板展示受 300s TTL、异步 DB 更新、`t` 10 分钟窗口以及 WS 认证 `authenticateNode` 调用 `clearAllNodeDevices` 清空设备缓存影响 |
| 5 | `Server->online` | 缓存 `SERVER_<TYPE>_ONLINE_USER`，TTL 3600s（读取端使用 `parent_id ?: id`）；Xboard **仅**在 `processTraffic` 收到非空 `traffic` 时写入 `count($data)`，不从 `alive`/`metrics` 更新 | `app/Services/ServerService.php:124-142`；`app/Models/Server.php:471-479` | 无流量期间会保留旧缓存最长 3600s；子节点显示父节点缓存；本实现不伪造流量心跳 |
| 6 | `StatController::online_users` | `User::where('t','>=',time()-600)->count()`，近 10 分钟内经异步 `TrafficFetchJob` 更新过 `t` 的全站唯一用户数 | `app/Http/Controllers/V2/Admin/StatController.php:33-34,87` | 受异步队列与无流量影响；不把节点 `active_users` 简单相加冒充全站唯一人数 |

## 7. 未验证项与已知限制

- **Linux AMD64/ARM64 构建**：本机为 macOS ARM64，无 Docker daemon 与交叉工具链，本机未实际编译 Linux AMD64/ARM64 二进制，也未在 Linux systemd 实机部署。Linux 构建由 `.github/workflows/xboard-sync.yml` 的 `ubuntu-22.04` / `ubuntu-22.04-arm` job 执行（与上游 `build.yml` 及 README 的 glibc 2.35 承诺一致），本次仅做了本地 macOS 构建与测试；**Linux 构建未实测（由 CI 执行）**。工作流语法与步骤按现有 `build.yml` 的 Rust 安装/构建方式编写，但未在 GitHub Actions 上运行验证。
- **真实面板/真实协议握手未联调**：未连接任何真实 Xboard 面板或 VPS，未读取真实密钥；Xboard `d826a3b` 的实际 `cert_config` 键名、VLESS Encryption `decryption` 字符串与 Oxrift `EncryptionProfile::inbound` 的互操作性、各协议真实客户端订阅握手仍需真实环境验证。mock 面板只覆盖协议契约与解码/上报路径。
- **节点状态采样平台**：`apps/proxy/src/runtime/managed/system_status.rs` 沿用上游实现，仅在 Linux 和 Windows 采样 CPU/内存/磁盘；macOS 上状态采样返回错误并记录一次警告（适配器层的 `status`/`metrics` 上报载荷已由 mock 测试验证；Linux CI 运行时采样未在本机执行）。
- **WS 部分可选事件与设备联动边界**：本实现接收 `sync.config/sync.users/sync.user.delta/sync.nodes/sync.devices` 并作为 REST 同步触发信号，不发送 WS `node.status` 与 `report.devices`，也**未实现** WS `report.devices` 上报或 `sync.devices` 中 IP 集合解析（`sync.devices` 仅触发 HTTP `alivelist` 立即刷新）；节点状态/指标通过 HTTP `/api/v2/server/report` 上报，在线设备的增删/离线清除通过 HTTP `alive` 上报，全局设备数通过 `alivelist` + 本地跨节点共享设备表实现（按 Xboard-Node 协议说明，REST-only 模式下全局设备数同步也可用）；真实 Xboard Redis/WS 设备联动仍未验证。
- **跨进程设备重连与换网窗口**：同进程跨节点共享设备表的 `recent` 豁免仅覆盖本进程 300s 内活跃过的 IP；跨进程（新 `Users` + 新 `SharedDeviceTracker`）或换新 IP 时，在面板 `alivelist` 缓存仍为旧值（Xboard Redis TTL 300s）期间会被拒绝，直到离线清除或 TTL 过期使 `alivelist` 降为 0 才允许。这是 `alivelist` 只提供计数、不提供 IP 集合的协议边界。
- **流量批次残留与对账**：`.oxrift-cache/traffic/` 下的 `.unconfirmed.json`（结果不明）与 `.ready.json`（待发）不会被自动删除或重放；停用/解绑只做醒目提醒。`.unconfirmed.json` 必须人工核对面板流量后处置，盲目重放可能重复计费；该目录与面板队列/Redis 的最终一致性需真实环境核对。
- **systemd 健康检查窗口**：`restart_service` 使用 `is-active` 立即检查 + `sleep 2` 复检；unit 为 `Type=exec`，无法捕获更晚发生的异步运行时故障（例如运行数分钟后崩溃），只能依赖 systemd `Restart=on-failure` 与外部监控。
- **设备限制边界**：本地共享设备表覆盖同一 Oxrift 进程内指向同一面板 URL 的 node 模式节点；跨 Oxrift 进程/机器依赖 Xboard `alivelist` 的全局设备数缓存（默认保质期 max(3*interval, 120s)），存在与面板上报周期相关的短暂延迟。
- **Xboard 全局 token 权限与停用语义**：受 Xboard 现有接口限制，无法按节点收窄密钥权限；面板停用节点在普通节点路径不会自动停止 Oxrift 监听，必须使用本地停用/解绑或移除配置。
- **Xboard 队列异步确认**：Xboard 的流量上报进入异步队列，HTTP 200 仅代表任务派发，队列 worker 失败/未运行可能导致流量实际未入账；Oxrift 侧无法感知，生产需监控队列。
- **证书与安全边界**：不读取面板下发的本机 `cert_file/key_file` 路径（避免任意文件读取）；`file` 模式必须通过本地 `tls_certificates` 配置；每节点 ACME `http_port` 不支持，使用全局 `acme.http_01`。
- **高级策略未实现**：不开发/不支持路由、DNS、Geo/geodata 策略下发；遇到不支持字段明确报错。
- **协议差异**：Shadowsocks 2022 chacha20、Mieru traffic_pattern、Shadowsocks 插件、ECH、PROXY protocol、TCP header obfuscation 不支持；TUIC 仅 v5、Hysteria 仅 v2。
- **安装脚本演练模式**：`OXRIFT_ROOT` 本地模式用于无 systemd 环境演练，不等于真实 systemd 安装验证；真实 Linux systemd 安装与 Linux `flock` 并发锁需在 Linux 主机或 CI 执行。默认发布源为 `https://github.com/peter2186668355/YQnode`（支持 `--repository` / `OXRIFT_REPOSITORY` 覆盖与本地 `file://` 发布目录）。
- **本定制版未发布**：没有 git push、没有发布 GitHub Release、没有上传任何制品；需在维护者复核后由人工推进推送与发布（或使用本地 `file://` 发布目录）。

## 8. 回滚与故障处理

- 安装/升级失败：脚本在校验失败时不会替换现有二进制/配置（临时文件清理），已有安装不受影响。
- 配置校验失败：检查 `oxrift check --config /etc/oxrift/oxrift.yaml` 的错误信息；不支持字段会明确报错字段名。
- 节点不工作：查看 `oxriftctl log`，确认面板 `server_token`、`node_id`、`server_pull_interval/push_interval` 非 0、节点 `route_ids` 与 `custom_*` 为空、TLS 证书配置模式符合支持列表。
- 需要临时停止/解绑：`oxriftctl disable-node <绑定> <节点ID>` 或 `oxriftctl unbind <绑定>`；需要恢复配置/程序：`oxriftctl rollback`。
- 流量批次残留：运行 `oxriftctl traffic-status`（或查看 `status`/`check`/`backup`/停用/解绑时的提醒），人工核对 `$config_dir/.oxrift-cache/traffic/` 下的 `.unconfirmed.json` / `.ready.json`；不会自动删除或重放。
- 上游同步冲突：按 `sync-upstream.sh` 输出的冲突文件列表在本地手工解决并提交，再重新运行脚本；在解决前不会生成任何 `-xb.N` 包。
