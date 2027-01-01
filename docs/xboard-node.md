# Oxrift 对接 Xboard 普通节点（Xboard-Node 模式）说明

本文档说明本定制分支 `custom/xboard-node` 在 Oxrift `v0.0.7`（上游提交 `48d3cb9`）基础上新增的 **Xboard 普通节点模式**（`interface: xbnode`、`mode: node`），以及增强同步、本地管理、上游同步和发布门禁。

上游来源与参考固定版本：

- Oxrift `v0.0.7`：`hajidishu/oxrift` 提交 `48d3cb913d980d700c374b053059be52d61d7efe`
- Xboard 参考：`cedar2025/Xboard` 提交 `d826a3b32f73bde24acce2a3ab033c6538ce121d`
- Xboard-Node 参考：`cedar2025/Xboard-Node` 提交 `0a29338e1f102a462363ce3527417029f89bab28`（`v1.13`）
- 只读分析报告：`/tmp/oxrift-xboard-report.md`（本地分析资料，不随仓库分发）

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
- 密钥通过 `--api-key-stdin` 或交互隐藏输入传入配置；日志与错误信息不包含 token（reqwest 错误统一去除 URL，响应 JSON 解码错误仅报告行列，不输出原始值）。
- 本地停用/解绑能力：配置字段 `disabled_node_ids` 与 `oxriftctl disable-node` / `enable-node` / `unbind`，不依赖面板停用节点后自动停止的假定。

### 1.2 增强版能力（可选，默认开启，可配置关闭并安全降级）

| 能力 | 默认 | 关闭方式 | 降级/说明 |
| --- | --- | --- | --- |
| WebSocket 实时同步 | 开启 | `websocket: false` | 面板关闭 WS 或握手失败时自动走 HTTP 轮询；断线/重连后立即做一次 REST 全量补偿，配合 ETag/304 避免遗漏和重复应用 |
| 握手周期设置 | 自动 | 面板不下发即忽略 | 解析 `/api/v2/server/handshake` 的 `settings.pull_interval/push_interval`；非 0 时覆盖节点配置周期 |
| 跨节点设备限制/IP 去重 | 开启 | `device_sync: false` | 同进程内指向同一面板 URL 的所有 node 模式节点共享本地设备计数（同一 IP 跨节点只占一个名额）；同时从 `/api/v1/server/UniProxy/alivelist` 拉取面板全局设备数，二者共同限制。同一共享 IP 已活跃时即使面板全局计数已达上限仍放行；新 IP 在全局计数已满时仍被拒绝。收到 WS `sync.devices`、`auth.success` 或 WS 断线返回前会使该节点 `alivelist` 缓存失效，下一次刷新立即请求并绕过 TTL 与失败退避；面板不支持时记录警告并保留本地限制 |
| 节点状态与运行指标上报 | 开启 | `metrics: false` | 使用普通节点可用接口 `POST /api/v2/server/report` 的 `status`/`metrics` 字段（不是机器模式 `machine/status`）；报告 CPU、内存、交换分区、磁盘（Linux/Windows 采样）、uptime、`active_users`（本周期在线用户数，即 `online` 映射的用户数）、`total_users`（当前面板用户列表中的用户规格总数）与 `kernel_status` |

增强版能力区分：**基础版**（配置/用户/流量/在线 IP/限速/多节点）为必选；WS、全局设备数同步、节点指标为可选，均支持面板或本地关闭后的轮询/本地限制降级。

WebSocket 协议按 Xboard-Node node 模式实现：

- 握手：`POST /api/v2/server/handshake`，JSON body `{token, node_id}`；
- 连接：`GET ws_url?token=...&node_id=...`（不带 `machine_id`）；
- 鉴权确认：严格要求 `auth.success` 的 `data.node_id == 当前节点 ID`（缺失或不匹配均拒绝连接并回退轮询）；
- 事件：`sync.config`、`sync.users`、`sync.user.delta`、`sync.nodes`、`sync.devices` 作为唤醒信号触发一次带鉴权的 REST 同步（复用 Oxrift 现有机器模式的安全模型：实际状态始终由严格解码的 REST 响应应用）；`ping` 回 `pong`；
- 重连：失败指数退避（2s→60s），面板 WS 关闭时每 60 秒重新探测（`Ok(false)` 路径）。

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
- 未传版本时从 `OXRIFT_REPOSITORY` 指向的发布源查询最新版本；默认占位为上游地址，但脚本会**拒绝安装不带 `-xb.N` 后缀的非定制版本**，避免误装原版或覆盖定制版。请将 `OXRIFT_REPOSITORY` 指向你的定制发布仓库，或显式指定本地/远端定制版本，例如 `v0.0.7-xb.1`。
- 如确需临时安装原版，必须显式设置 `OXRIFT_ALLOW_UPSTREAM=1`；不建议在已安装定制版的机器上这样做。
- 本地 `file://` 发布源与非 Linux systemd 环境可使用练习模式：设置 `OXRIFT_ROOT=/tmp/oxrift-root`，脚本会把安装路径映射到该根目录下并跳过 root/systemd 要求（用于本地演练，真实部署仍使用默认 `/etc/oxrift`、`/usr/local/bin` 与 systemd）。

### 3.2 升级、备份与回滚

- 升级：重复执行安装命令并指定/发现新的 `vX.Y.Z-xb.N` 版本；或 `oxriftctl update [vX.Y.Z-xb.N]`。安装前若已存在配置/程序，会先自动备份到 `/etc/oxrift/backups/<UTC时间>-pre-install-XXXXXX/`。
- 手动备份：`oxriftctl backup`，保存 `oxrift.yaml`（含所有面板绑定、节点列表、`disabled_node_ids`、`tls_certificates` 路径）、`oxrift` 二进制、`oxriftctl`、systemd unit 与版本信息；备份不包含私钥文件本体（配置中仅保留路径）。
- 回滚：`oxriftctl rollback [备份目录名]`，默认选择最近一份备份，恢复配置、二进制、管理脚本与 unit。回滚会先把备份中的 `oxrift.yaml` 与 `oxrift` 暂存到临时文件，并用暂存的内核执行 `check --config` 预校验；预校验失败时报错并清理临时文件，不覆盖线上配置与二进制。回滚前请确认目标备份。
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

### 3.4 管理脚本帮助

```text
oxriftctl [edit|start|stop|restart|status|log|enable|disable|check|version|update [vX.Y.Z-xb.N]|backup|rollback [备份名]|disable-node 绑定 节点ID|enable-node 绑定 节点ID|unbind 绑定|uninstall]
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
- `multiplex` 的 `brutal.enabled=true`、`max_connections` 非空、未知协议 → 报错；支持的协议为 `h2mux`、`smux`、`yamux`（缺省沿用全部）；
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

1. 只在工作区干净时执行；检测官方稳定 tag（`^v[0-9]+\.[0-9]+\.[0-9]+$`，排除 rc/beta/自定义后缀）；默认从 `https://github.com/hajidishu/oxrift` 的 tags 检测，可用 `--upstream-repo` / `--upstream-url` / `--upstream-ref` 覆盖。
2. 执行 `git merge --no-ff --no-commit` 合并上游 tag；发生冲突时立即 `git merge --abort`，列出冲突文件，以退出码 10 中止，**不生成任何定制包**，并提示人工处理。
3. 合并后校验定制改动标记；缺失则回退合并、退出码 11。
4. 读取工作区 `Cargo.toml` 版本，默认取该版本下一个未使用的 `-xb.N`（或 `--revision` 指定），输出版本信息。
5. 运行回归测试（默认 `cargo test --locked --workspace`，可用 `OXRIFT_SYNC_TEST_CMD` 覆盖）；失败退出码 20，不打包；若本次运行创建了上游合并提交，会在 stderr 提示可运行 `git reset --hard HEAD~1` 回退或修复后重试。
6. 调用 `scripts/build-release.sh` 构建当前主机目标（CI 中按 Linux AMD64/ARM64 分别构建）；失败退出码 21，不打包；同样在创建过合并提交时提示 `git reset --hard HEAD~1` 回退或修复后重试。
7. 只有上述全部通过，才调用 `scripts/package-release.sh` 生成带 `-xb.N` 后缀的 tar.gz 包、`VERSION`、分平台 `SHA256SUMS.<platform>`、汇总 `SHA256SUMS`（覆盖所有 `oxrift-<platform>` 二进制、`packages/oxrift-xboard-<version>-<platform>.tar.gz` 与 `install.sh`，可直接 `sha256sum -c SHA256SUMS`）、`release-manifest.json` 并放在 `dist/`（默认 `dist/`，可 `--out-dir` 覆盖）。
8. 脚本**不执行 git push、不创建远程、不创建 GitHub Release、不上传制品、不部署**。

### 5.3 GitHub Actions 配置

`.github/workflows/xboard-sync.yml`：

- 触发：每周定时、`workflow_dispatch`（可填 `upstream_ref` / `revision`）、推送 `custom/xboard-node` 分支；
- `linux-amd64`（`ubuntu-24.04`）与 `linux-arm64`（`ubuntu-24.04-arm`）两个 job 分别在本地运行 `sync-upstream.sh --merge-only` 检测并合并上游稳定版，任一 job 冲突/失败都会使 release-gate 不执行；workflow_dispatch 输入通过 step `env`（`INPUT_UPSTREAM_REF`/`INPUT_REVISION`）传递，不在 `run:` 中内联 `${{ ... }}`；`version.env`（含 `UPSTREAM_TAG`）复制到 `dist/version.env` 随平台 artifact 上传；
- `linux-amd64` job 运行完整 `cargo test --locked --workspace`；
- 两个 job 用 `scripts/build-release.sh` 以 `-xb.N` 版本环境变量 `OXRIFT_CUSTOM_VERSION` 构建 release 二进制，校验 `--version` 输出，产物名分别为 `oxrift-linux-amd64`、`oxrift-linux-arm64`；
- `release-gate` job `needs: [linux-amd64, linux-arm64]`，仅当两个构建全部成功时执行：`checkout` 使用 `fetch-depth: 0`，校验两端 `VERSION` 与 `version.env` 中的 `UPSTREAM_TAG` 一致且格式正确，先在干净检出中运行 `sync-upstream.sh --merge-only --upstream-ref "$upstream_tag"` 重建同一上游合并提交，确保打包的 `install.sh`/`README.md`/`LICENSE`/`docs/xboard-node.md` 来自合并后的树，再运行 `package-release.sh --require-linux` 生成定制发布包，上传前校验 `release/SHA256SUMS` 存在并通过 `sha256sum -c`；
- 工作流**不推送代码、不发布 Release、不部署**；需要在人工复核后手动发布。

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

## 7. 未验证项与已知限制

- **Linux AMD64/ARM64 构建**：本机为 macOS ARM64，无 Docker daemon 与交叉工具链，本机未实际编译 Linux AMD64/ARM64 二进制。Linux 构建由 `.github/workflows/xboard-sync.yml` 的 `ubuntu-24.04` / `ubuntu-24.04-arm` job 执行，本次仅做了本地 macOS 构建与测试；**Linux 构建未实测（由 CI 执行）**。工作流语法与步骤按现有 `build.yml` 的 Rust 安装/构建方式编写，但未在 GitHub Actions 上运行验证。
- **真实面板/真实协议握手未联调**：未连接任何真实 Xboard 面板或 VPS，未读取真实密钥；Xboard `d826a3b` 的实际 `cert_config` 键名、VLESS Encryption `decryption` 字符串与 Oxrift `EncryptionProfile::inbound` 的互操作性、各协议真实客户端订阅握手仍需真实环境验证。mock 面板只覆盖协议契约与解码/上报路径。
- **节点状态采样平台**：`apps/proxy/src/runtime/managed/system_status.rs` 沿用上游实现，仅在 Linux 和 Windows 采样 CPU/内存/磁盘；macOS 上状态采样返回错误并记录一次警告（适配器层的 `status`/`metrics` 上报载荷已由 mock 测试验证；Linux CI 运行时采样未在本机执行）。
- **WS 部分可选事件**：本实现接收 `sync.config/sync.users/sync.user.delta/sync.nodes/sync.devices` 并作为 REST 同步触发信号，不发送 WS `node.status` 与 `report.devices`；节点状态/指标通过 HTTP `/api/v2/server/report` 上报，全局设备数通过 `alivelist` + 本地跨节点共享设备表实现（按 Xboard-Node 协议说明，REST-only 模式下全局设备数同步也可用）。
- **设备限制边界**：本地共享设备表覆盖同一 Oxrift 进程内指向同一面板 URL 的 node 模式节点；跨 Oxrift 进程/机器依赖 Xboard `alivelist` 的全局设备数缓存（默认保质期 max(3*interval, 120s)），存在与面板上报周期相关的短暂延迟。
- **Xboard 全局 token 权限与停用语义**：受 Xboard 现有接口限制，无法按节点收窄密钥权限；面板停用节点在普通节点路径不会自动停止 Oxrift 监听，必须使用本地停用/解绑或移除配置。
- **Xboard 队列异步确认**：Xboard 的流量上报进入异步队列，HTTP 200 仅代表任务派发，队列 worker 失败/未运行可能导致流量实际未入账；Oxrift 侧无法感知，生产需监控队列。
- **证书与安全边界**：不读取面板下发的本机 `cert_file/key_file` 路径（避免任意文件读取）；`file` 模式必须通过本地 `tls_certificates` 配置；每节点 ACME `http_port` 不支持，使用全局 `acme.http_01`。
- **高级策略未实现**：不开发/不支持路由、DNS、Geo/geodata 策略下发；遇到不支持字段明确报错。
- **协议差异**：Shadowsocks 2022 chacha20、Mieru traffic_pattern、Shadowsocks 插件、ECH、PROXY protocol、TCP header obfuscation 不支持；TUIC 仅 v5、Hysteria 仅 v2。
- **安装脚本演练模式**：`OXRIFT_ROOT` 本地模式用于无 systemd 环境演练，不等于真实 systemd 安装验证；真实 Linux systemd 安装需在 Linux 主机或 CI 执行。默认发布源为上游占位，必须配置 `OXRIFT_REPOSITORY` 指向实际定制发布源才能一键联网安装。
- **本定制版未发布**：没有 git push、没有远程仓库、没有 GitHub Release、没有上传任何制品；`to install from release` 需先自行构建/发布定制版本（或使用本地 `file://` 发布目录）。

## 8. 回滚与故障处理

- 安装/升级失败：脚本在校验失败时不会替换现有二进制/配置（临时文件清理），已有安装不受影响。
- 配置校验失败：检查 `oxrift check --config /etc/oxrift/oxrift.yaml` 的错误信息；不支持字段会明确报错字段名。
- 节点不工作：查看 `oxriftctl log`，确认面板 `server_token`、`node_id`、`server_pull_interval/push_interval` 非 0、节点 `route_ids` 与 `custom_*` 为空、TLS 证书配置模式符合支持列表。
- 需要临时停止/解绑：`oxriftctl disable-node <绑定> <节点ID>` 或 `oxriftctl unbind <绑定>`；需要恢复配置/程序：`oxriftctl rollback`。
- 上游同步冲突：按 `sync-upstream.sh` 输出的冲突文件列表在本地手工解决并提交，再重新运行脚本；在解决前不会生成任何 `-xb.N` 包。
