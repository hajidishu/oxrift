# ACME 自动证书

Oxrift 可为本地 TLS 入站，以及 V2Node、Xboard 和 PPanel 托管的 TLS 入站自动签发和续期证书。默认使用 Let's Encrypt。签发的证书和私钥保存在 `oxrift.yaml` 旁的 `.oxrift-cache/acme/`，重启时复用。

## HTTP 验证

在本地代理配置的入站中填写：

```yaml
security:
  type: tls
  acme:
    domains: ["edge.example.com"]  # 客户端使用的证书域名，可填写多个
    challenge: http_01
```

托管入站在面板选「HTTP 申请」，填写节点证书域名。Oxrift 会按需启动共用的验证监听。域名的 A 和 AAAA 记录应指向可以访问验证路径的服务器，公网 TCP 80 必须可达。

80 端口由 Nginx 等 Web 服务使用时，在 `oxrift.yaml` 中填写该服务的站点目录。Oxrift 写入 `.well-known/acme-challenge/` 下的验证文件，Web 服务通过现有的 80 端口对外提供。

```yaml
acme:
  email: "ops@example.com"  # 可选，ACME 账号联系邮箱
  http_01:
    webroot: "./www"  # Web 服务的站点目录，Oxrift 需有写权限
```

| 全局字段 | 说明 |
| --- | --- |
| `acme.email` | 可选。ACME 账号联系邮箱。 |
| `acme.directory_url` | 可选。CA 的 ACME 目录地址，默认用 Let's Encrypt 正式环境。 |
| `acme.http_01.listen` | 可选。指定验证监听地址，例如 `"127.0.0.1:8080"`。使用内部端口时，公网 80 要转发验证请求到此地址。 |
| `acme.http_01.webroot` | 可选。现有 Web 服务的站点目录。相对路径从 `oxrift.yaml` 所在目录算起。与 `listen` 二选一。 |

## DNS 验证

公网 80 不可用或需要通配符证书时，可以选 DNS 验证。下面以 Cloudflare 为例。

```yaml
security:
  type: tls
  acme:
    domains: ["*.example.com"]
    challenge: dns_01
    dns:
      provider: cloudflare
      api_token: "填入 Cloudflare API Token"
      # zone_api_token: "分开授权时填写用于查询区域的 Token"
```

Token 需要对应域名的 Zone Read 和 DNS Edit 权限。分开授权时，`zone_api_token` 用于查询区域，`api_token` 用于管理验证 TXT 记录。

### 其他服务商

保留上例的 `domains` 和 `challenge: dns_01`，按服务商替换 `dns`。凭据需要有创建和删除 TXT 记录的权限，建议限定到申请证书的域名。

#### 阿里云 DNS

```yaml
dns:
  provider: alidns
  access_key_id: "填入 AccessKey ID"
  access_key_secret: "填入 AccessKey Secret"
  zone: example.com  # 可选，DNS 控制台中的域名
```

#### 腾讯云 DNSPod

```yaml
dns:
  provider: dnspod
  secret_id: "填入腾讯云 SecretId"
  secret_key: "填入腾讯云 SecretKey"
  zone: example.com  # 可选
```

此处使用腾讯云 API 3.0 密钥。旧版 DNSPod ID 和 Token 不适用。

#### DigitalOcean

```yaml
dns:
  provider: digitalocean
  api_token: "填入 API Token"
  zone: example.com  # 可选
```

这三家省略 `zone` 时会通过公共 DNS 查询 SOA，自动查找托管区域。申请 `*.edge.example.com` 时，如果控制台管理的是 `example.com`，就填 `example.com`。若单独托管了 `edge.example.com`，就填子域名。多个区域共用一张证书时请省略该字段。

### 面板配置

V2Node、XBNode 和 PPanel 选择「DNS 申请」。面板支持的选项以实际版本为准。下面是服务商名称和凭据字段示例，请替换其中的值。

| 服务商名称 | 凭据 |
| --- | --- |
| `cloudflare` | `CF_DNS_API_TOKEN=你的令牌` |
| `alidns` | `ALICLOUD_ACCESS_KEY=你的ID,ALICLOUD_SECRET_KEY=你的密钥` |
| `tencentcloud` 或 `dnspod` | `TENCENTCLOUD_SECRET_ID=你的ID,TENCENTCLOUD_SECRET_KEY=你的密钥` |
| `digitalocean` | `DO_AUTH_TOKEN=你的令牌` |

面板使用文本框时，多项凭据用英文逗号或换行分隔。除 Cloudflare 外，可以加上 `DNS_ZONE=example.com` 指定区域。Oxrift 通过 Cloudflare 公共 DNS 检查 TXT 记录，验证完成后按记录 ID 清理本次创建的记录。

## 启动和续期

`security.acme` 适用于 TLS 入站，与 `certificate_file`、`private_key` 二选一。首次签发前，该入站等待证书，其他入站照常启动。续期由 Oxrift 在后台处理，新握手使用续期后的证书，已有连接继续运行。
