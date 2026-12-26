# oxrift 性能基准测试

## 1. 测试范围与指标说明

> 测试在一台 Debian 13 虚拟机（2 vCPU、929 MiB 内存）上通过本机回环完成。每组测试运行 6 轮，每轮上传和下载各持续至少 65 秒。表中各项分别取最优值，吞吐量不代表公网带宽。

- **指标含义**：
  - **内存**：`idle_rss_mib`、`held_rss_mib`、`peak_rss_mib`，单位 MiB，越低越好。
  - **短连接与延迟**：`short_rps`（越高越好）、`p99_ms`（越低越好）。
  - **吞吐量**：`down_mbps`（下行）、`up_mbps`（上行），单位 Mbps，越高越好。
  - **服务端 CPU 效率**：`down_cpu_s_gib`、`up_cpu_s_gib`，此指标衡量内核转发数据所需的 CPU 时间，单位 s/GiB，越低越好。

---

## 2. 分协议横向对比

### 2.1 `vless-reality`

| 指标 | 方向 | `oxrift` | `xray` | `sing-box` |
| :--- | :---: | :---: | :---: | :---: |
| `空闲内存idle_rss_mib` | ↓ | **16.80 MiB** | 41.55 MiB | 57.06 MiB |
| `驻留内存held_rss_mib` | ↓ | **20.80 MiB** | 51.95 MiB | 65.82 MiB |
| `峰值内存peak_rss_mib` | ↓ | **21.63 MiB** | 61.80 MiB | 72.74 MiB |
| `short_rps` | ↑ | **576.20 req/s** | 332.19 req/s | 302.86 req/s |
| `p99_ms` | ↓ | **41.83 ms** | 69.72 ms | 75.36 ms |
| `下行吞吐量` | ↑ | **2470.32 Mbps** | 1521.99 Mbps | 2271.54 Mbps |
| `上行吞吐量` | ↑ | **2611.36 Mbps** | 1795.73 Mbps | 2272.80 Mbps |
| `cpu效率（下行）` | ↓ | **1.91 s/GiB** | 3.64 s/GiB | 2.31 s/GiB |
| `cpu效率（上行）` | ↓ | **1.97 s/GiB** | 3.93 s/GiB | 2.60 s/GiB |

### 2.2 `anytls`

> xray 不支持 anytls

| 指标 | 方向 | `oxrift` | `sing-box` |
| :--- | :---: | :---: | :---: |
| `空闲内存idle_rss_mib` | ↓ | **16.86 MiB** | 58.28 MiB |
| `驻留内存held_rss_mib` | ↓ | **21.32 MiB** | 70.33 MiB |
| `峰值内存peak_rss_mib` | ↓ | **24.56 MiB** | 84.31 MiB |
| `short_rps` | ↑ | **903.33 req/s** | 754.30 req/s |
| `p99_ms` | ↓ | **34.16 ms** | 42.24 ms |
| `下行吞吐量` | ↑ | **2641.02 Mbps** | 2207.76 Mbps |
| `上行吞吐量` | ↑ | **2435.74 Mbps** | 2200.14 Mbps |
| `cpu效率（下行）` | ↓ | **1.86 s/GiB** | 2.67 s/GiB |
| `cpu效率（上行）` | ↓ | **2.11 s/GiB** | 2.40 s/GiB |

本次测试中，Oxrift 的 VLESS + REALITY 各项指标均优于 Xray 和 sing-box。AnyTLS 仅与 sing-box 对比，Oxrift 各项指标均领先。