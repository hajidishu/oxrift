# 性能对比

另见[双机长时间测试](./performance-long.md)，每轮下载和上传各持续至少 65 秒。

2026 年 12 月 20 日，在同一台 Linux 虚拟机上对比了三款内核的服务端入站。保持 150 条连接时，Oxrift 在三组测试中的常驻内存和短连接 P99 延迟均最低。VLESS 上传时 sing-box 吞吐最高，Shadowsocks 上传时 Xray 每 GiB 消耗的 CPU 时间最少。

每项取 6 轮算术平均值。**吞吐量括号内为单轮最小值和最大值**，单位为 MiB/s。各轮吞吐波动较大，结果只反映本次回环测试的负载。

## VLESS + REALITY + TCP

[VLESS](./inbounds/vless.md) 使用 [RAW TCP](./transports/raw.md) 和 [REALITY](./security/reality.md)，未启用 Vision。客户端使用 Chrome 指纹，REALITY 握手目标是本机的 TLS 1.3 服务。

| 指标 | Oxrift | Xray | sing-box |
| --- | ---: | ---: | ---: |
| 空载 RSS（MiB） | 17.3 | 44.2 | 60.3 |
| 常驻连接 RSS（MiB） | 21.2 | 53.6 | 70.0 |
| 峰值 RSS（MiB） | 22.6 | 63.2 | 73.1 |
| 短连接（次/秒） | 505 | 291 | 285 |
| 短连接 P99（ms） | 51.82 | 83.30 | 76.94 |
| 下载（MiB/s） | 110.6（14–174） | 107.4（27–164） | 66.0（14–226） |
| 上传（MiB/s） | 73.6（14–264） | 103.7（25–235） | 141.2（28–252） |
| 下载 CPU（秒/GiB） | 1.70 | 3.17 | 1.95 |
| 上传 CPU（秒/GiB） | 1.94 | 3.56 | 2.44 |

## AnyTLS + TCP

[AnyTLS](./inbounds/anytls.md) 使用原生 TCP 和 TLS，客户端信任测试 CA 并校验证书。Xray 26.11.9 在配置检查时返回 `unknown config id: anytls`，因此本组只列两款内核。

| 指标 | Oxrift | sing-box |
| --- | ---: | ---: |
| 空载 RSS（MiB） | 17.3 | 59.2 |
| 常驻连接 RSS（MiB） | 21.8 | 71.0 |
| 峰值 RSS（MiB） | 25.0 | 76.2 |
| 短连接（次/秒） | 883 | 738 |
| 短连接 P99（ms） | 32.49 | 44.92 |
| 下载（MiB/s） | 216.7（14–371） | 185.7（57–266） |
| 上传（MiB/s） | 163.0（14–342） | 58.8（12–116） |
| 下载 CPU（秒/GiB） | 1.67 | 2.25 |
| 上传 CPU（秒/GiB） | 2.06 | 2.39 |

常驻阶段，两个服务端都记录到 150 条已建立的入站 TCP 连接。短连接阶段允许 AnyTLS 复用会话，因此短连接速率不能直接换算为每秒 TLS 握手次数。

## Shadowsocks AES-256-GCM

[Shadowsocks](./inbounds/shadowsocks.md) 使用经典 AEAD 的 `aes-256-gcm`，单个共享密码，只测 TCP 转发。

| 指标 | Oxrift | Xray | sing-box |
| --- | ---: | ---: | ---: |
| 空载 RSS（MiB） | 14.2 | 34.0 | 58.9 |
| 常驻连接 RSS（MiB） | 17.2 | 43.4 | 68.5 |
| 峰值 RSS（MiB） | 18.8 | 60.8 | 79.1 |
| 短连接（次/秒） | 812 | 677 | 679 |
| 短连接 P99（ms） | 30.44 | 42.09 | 38.41 |
| 下载（MiB/s） | 158.5（23–251） | 52.2（16–93） | 99.3（23–201） |
| 上传（MiB/s） | 212.3（28–301） | 92.3（14–222） | 110.5（9–215） |
| 下载 CPU（秒/GiB） | 1.96 | 1.70 | 2.14 |
| 上传 CPU（秒/GiB） | 2.86 | 2.15 | 3.56 |

## 测试方法

```text
压测程序 → SOCKS5 → sing-box 客户端 → 被测服务端 → 直连 TCP 回显程序
```

- **环境**　Debian 13，x86-64，2 个 vCPU，929 MiB 内存。所有流量走本机回环，客户端、服务端和压测程序共享 CPU。
- **版本**　Oxrift `a6895c2`（Rust 1.92，Release，Thin LTO）、Xray 26.11.9、sing-box 1.14.7。所有测试使用 sing-box 1.14.7 客户端。
- **账号**　VLESS 和 AnyTLS 各加载 5,000 个账号，Shadowsocks 使用单个密码。每组只用一个账号发起连接，比较时应看同一协议下的结果。
- **轮次**　每轮轮换内核顺序，重新启动服务端和客户端。建立 150 条连接并校验回显，保持这些连接完成短连接、下载和上传测试，最后逐条复查收发。
- **内存**　空载 RSS 在加载配置并开始监听后采样，常驻连接 RSS 在短连接测试前采样。峰值取本轮服务端进程的最高 RSS。三项均不含客户端进程和内核套接字占用。
- **短连接**　每轮以 16 并发发起 300 次请求，从连接 SOCKS5 入口计时，直到收到正确的 8 字节回显。P99 先逐轮计算，再取平均。48 轮共 14,400 次请求，全部成功。
- **吞吐**　每个方向另建 4 条连接，每条传输 48 MiB，逐块校验数据。先测目标向客户端的下载，再测客户端向目标的上传，建连耗时不计入吞吐。
- **CPU**　每转发 1 GiB 数据，服务端进程消耗的用户态和内核态 CPU 秒数，越低越好。
## 2026-12-22 单机长测复核

本次复核在授权测试 VM `192.168.198.137` 上完成，所有流量为 IPv4 loopback。每个支持的组合完成 6 个 full 轮次；每轮 150 条常驻连接、16 并发短连接 300 次、4 条下载流持续 65 秒后再进行 4 条上传流持续 65 秒。每个 64 KiB 数据块都校验内容，单流最多保持 8 个未确认块。

共得到 48 条 full 记录和 8 条 smoke 记录，全部 `status=ok`，错误数为 0。Xray 26.11.9 不支持 AnyTLS（`unknown config id: anytls`），因此 AnyTLS 只有 Oxrift 和 sing-box。

本次 full 记录的每项最佳值如下；吞吐和短连接速率取高值，RSS、CPU 和 P99 延迟取低值。括号内为轮次。

| 协议 | 指标 | Oxrift | Xray | sing-box |
| --- | --- | ---: | ---: | ---: |
| VLESS REALITY | 下载 MiB/s | 294.49 (5) | 190.55 (6) | 270.79 (6) |
| VLESS REALITY | 上传 MiB/s | 311.30 (4) | 224.11 (3) | 266.54 (6) |
| VLESS REALITY | 短连接/s | 576.20 (3) | 349.00 (4) | 311.67 (3) |
| AnyTLS | 下载 MiB/s | 314.83 (6) | — | 263.19 (4) |
| AnyTLS | 上传 MiB/s | 290.36 (6) | — | 262.22 (4) |
| AnyTLS | 短连接/s | 903.33 (4) | — | 754.30 (4) |
| Shadowsocks AES-256-GCM | 下载 MiB/s | 222.58 (2) | 178.21 (3) | 210.06 (3) |
| Shadowsocks AES-256-GCM | 上传 MiB/s | 272.49 (5) | 277.46 (2) | 268.92 (6) |
| Shadowsocks AES-256-GCM | 短连接/s | 934.00 (2) | 658.72 (3) | 708.37 (4) |

原始 JSONL、支持矩阵、远端版本哈希和逐项最佳值保存在本地 `.local/single-best/data/`，不属于发布文档内容。
### Verified per-core best values

The exact machine-readable values are in `.local/single-best/data/summary.csv`. The corrected throughput maxima are: VLESS download Oxrift 294.485 (round 5), Xray 181.435 (round 4), sing-box 270.789 (round 5); VLESS upload Oxrift 311.299 (round 4), Xray 214.068 (round 5), sing-box 270.939 (round 3). AnyTLS download is Oxrift 314.834 (round 6), sing-box 263.186 (round 5); upload is Oxrift 290.362 (round 6), sing-box 262.277 (round 6). Shadowsocks download is Oxrift 222.575 (round 2), Xray 175.467 (round 2), sing-box 210.140 (round 2); upload is Oxrift 226.418 (round 2), Xray 277.455 (round 2), sing-box 221.887 (round 2).
