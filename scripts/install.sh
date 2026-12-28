#!/usr/bin/env bash
set -euo pipefail

fail() {
    printf 'Oxrift 安装失败：%s\n' "$*" >&2
    exit 1
}

version=
panel_interface=
api_host=
api_key=
panel_name=
ids=
id_option=
add_only=false
config_dir=/etc/oxrift
config="$config_dir/oxrift.yaml"
unit=/etc/systemd/system/oxrift.service
binary=/usr/local/bin/oxrift
manager=/usr/local/bin/oxriftctl

while (($#)); do
    case $1 in
        --interface|--api-host|--api-key|--name|--node-id|--machine-id|--server-id)
            [[ -n ${2:-} ]] || fail "$1 需要填写值。"
            case $1 in
                --interface) panel_interface=$2 ;;
                --api-host) api_host=$2 ;;
                --api-key) api_key=$2 ;;
                --name) panel_name=$2 ;;
                *) [[ -z $id_option ]] || fail '请只填写一次 ID 参数。'
                   id_option=$1
                   ids=$2 ;;
            esac
            shift 2
            ;;
        -h|--help)
            echo 'bash install.sh [vX.Y.Z] [--interface 接口 --api-host 地址 --api-key 密钥 --name 名称 ID参数]'
            echo 'v2node --node-id 12,13 | xbnode --machine-id 7 | ppanel --server-id 3,4'
            exit 0 ;;
        -*) fail "未知选项：$1" ;;
        *) [[ -z $version && $add_only == false ]] || fail '版本参数错误。'
           version=$1
           shift ;;
    esac
done

case $panel_interface in
    '') [[ -z $api_host$api_key$ids$panel_name && $add_only == false ]] || fail '请填写 --interface。' ;;
    v2node) [[ $id_option == --node-id ]] || fail 'V2Node 需要 --node-id。' ;;
    xbnode) [[ $id_option == --machine-id && $ids != *,* ]] || fail 'XBNode 需要单个 --machine-id。' ;;
    ppanel) [[ $id_option == --server-id ]] || fail 'PPanel 需要 --server-id。' ;;
    *) fail '支持 v2node、xbnode 和 ppanel。' ;;
esac
if [[ -n $panel_interface ]]; then
    [[ -n $api_host && -n $api_key ]] || fail '请提供 --api-host 和 --api-key。'
    [[ $api_host$api_key != *[[:cntrl:]]* ]] || fail '地址和密钥不能包含控制字符。'
    [[ -z $panel_name || $panel_name =~ ^[a-zA-Z_][a-zA-Z0-9_-]*$ ]] || fail '请使用字母或下划线开头的名称，可含数字和短横线。'
    [[ $ids =~ ^[1-9][0-9]*(,[1-9][0-9]*)*$ ]] || fail 'ID 必须是正整数，多个 ID 用英文逗号分隔。'
fi

has_yaml() {
    python3 -I -c 'import yaml' 2>/dev/null
}

dependencies() {
    local family=unknown
    local -a packages=()
    if command -v apt-get >/dev/null; then family=apt
    elif command -v dnf >/dev/null; then family=dnf
    elif command -v yum >/dev/null; then family=yum
    fi
    command -v curl >/dev/null || packages+=(curl)
    [[ -s /etc/ssl/certs/ca-certificates.crt || -s /etc/pki/tls/certs/ca-bundle.crt ]] || packages+=(ca-certificates)
    command -v sha256sum >/dev/null || packages+=(coreutils)
    command -v awk >/dev/null || packages+=(gawk)
    command -v flock >/dev/null && command -v runuser >/dev/null || packages+=(util-linux)
    if ! command -v useradd >/dev/null; then
        if [[ $family == apt ]]; then packages+=(passwd); else packages+=(shadow-utils); fi
    fi
    if [[ -n $panel_interface ]] && ! has_yaml; then
        packages+=(python3)
        if [[ $family == apt ]]; then packages+=(python3-yaml); else packages+=(python3-pyyaml); fi
    fi
    if [[ $version == v0.0.1 ]] && ! command -v tar >/dev/null; then packages+=(tar); fi
    if ((${#packages[@]})); then
        case $family in
            apt)
                DEBIAN_FRONTEND=noninteractive apt-get update
                DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${packages[@]}" ;;
            dnf|yum) "$family" install -y "${packages[@]}" ;;
            *) fail "请先安装依赖：${packages[*]}" ;;
        esac
    fi
    [[ -z $panel_interface ]] || has_yaml || fail '需要 Python 3 和 PyYAML。'
}

write_config() {
    if [[ -z $panel_interface ]]; then
        printf 'schema_version: 2\n'
        return
    fi
    PANEL_KEY=$api_key python3 -I - "$config" "$panel_interface" "$api_host" "$ids" "$panel_name" <<'PY'
import json, os, sys
from pathlib import Path
import yaml

path, kind, url, ids, name = sys.argv[1:]
path = Path(path)
source = path.read_text(encoding="utf-8") if path.exists() else "schema_version: 2\n"
key = os.environ["PANEL_KEY"]
numbers = ids.split(",")
if len(set(numbers)) != len(numbers):
    sys.exit("ID 不能重复")
field = {"xbnode":"machine_id", "ppanel":"server_ids", "v2node":"node_ids"}[kind]
secret = "secret_key" if kind == "ppanel" else "token"
fields = {"interface": kind, "url": url, secret: key, field: numbers}
if kind == "xbnode":
    fields.update(mode="machine", machine_id=ids)

def parse(text):
    try:
        return yaml.load(text, Loader=yaml.BaseLoader)
    except yaml.YAMLError:
        sys.exit("无法读取 YAML，请检查主配置格式")

data = parse(source)
if not isinstance(data, dict) or not isinstance(data.get("remote_configs", {}), dict):
    sys.exit("主配置和 remote_configs 必须是映射")
bindings = data.setdefault("remote_configs", {})
for existing, panel in bindings.items():
    if not isinstance(panel, dict):
        sys.exit("已有面板配置格式错误")
    if panel.get("interface") != kind or str(panel.get("url")).rstrip("/") != url.rstrip("/"):
        continue
    previous = panel.get(field, [])
    if kind == "xbnode":
        previous = [previous]
    if set(numbers).intersection(previous):
        if (not name or name == existing) and set(numbers) == set(previous) and panel.get(secret) == key:
            sys.stdout.write(source)
            sys.exit()
        sys.exit("面板 ID 与已有绑定重叠，请使用 oxriftctl edit 修改")
taken = set(bindings) | set(data.get("config_files", {}))
if name in taken:
    sys.exit("绑定名已存在，请更换 --name")
if not name:
    name = "panel"
    n = 1
    while name in taken:
        n += 1
        name = "panel_" + str(n)

# Insert at the YAML mapping boundary without reserializing user settings.
root = yaml.compose(source, Loader=yaml.BaseLoader)
remote = next((v for k, v in root.value if k.value == "remote_configs"), None)
target = remote or root
encoded = dict(fields)
encoded["url"] = json.dumps(url, ensure_ascii=False)
encoded[secret] = json.dumps(key, ensure_ascii=False)
if kind != "xbnode":
    encoded[field] = "[" + ", ".join(numbers) + "]"
pairs = [k + ": " + v for k, v in encoded.items()]
entry = json.dumps(name) + ":"
if target.flow_style:
    i = target.start_mark.index + 1
    snippet = entry + " {" + ", ".join(pairs) + "}"
    if remote is None:
        snippet = "remote_configs: {" + snippet + "}"
    snippet += ", " if target.value else ""
else:
    mark = target.value[0][0].start_mark
    i = mark.index - mark.column
    pad = " " * mark.column
    snippet = ""
    if remote is None:
        snippet = pad + "remote_configs:\n"
        pad += "  "
    snippet += pad + entry + "\n" + "".join(pad + "  " + p + "\n" for p in pairs)
result = source[:i] + snippet + source[i:]
bindings[name] = fields
if parse(result) != data:
    sys.exit("无法安全追加，请使用 oxriftctl edit")
sys.stdout.write(result)
PY
}

[[ $EUID -eq 0 ]] || fail '请用 root 用户运行。'
[[ $(uname -s) == Linux && -d /run/systemd/system ]] || fail '需要运行 systemd 的 Linux 系统。'

case $(uname -m) in
    x86_64) asset=oxrift-linux-amd64 ;;
    aarch64) asset=oxrift-linux-arm64 ;;
    *) fail '支持 x86_64 和 aarch64。' ;;
esac

dependencies
for command in curl sha256sum systemctl useradd runuser flock; do
    command -v "$command" >/dev/null || fail "缺少命令 $command。"
done

repository=https://github.com/hajidishu/oxrift
if [[ -z $version ]]; then
    latest=$(curl -fsSL --retry 3 -o /dev/null -w '%{url_effective}' "$repository/releases/latest")
    version=${latest##*/}
fi
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail '版本格式应为 v0.0.1。'
release_url="$repository/releases/download/$version"

work_dir=$(mktemp -d)
staged_binary=
staged_config=
cleanup() {
    rm -rf -- "$work_dir"
    if [[ -n $staged_binary ]]; then
        rm -f -- "$staged_binary"
    fi
    if [[ -n $staged_config ]]; then
        rm -f -- "$staged_config"
    fi
}
trap cleanup EXIT

curl -fsSL --retry 3 "$release_url/SHA256SUMS" -o "$work_dir/SHA256SUMS"
expected=$(awk -v asset="$asset" '$2 == asset { print $1 }' "$work_dir/SHA256SUMS")
if [[ -z $expected && $version == v0.0.1 ]]; then
    command -v tar >/dev/null || fail '安装旧版压缩包需要 tar。'
    asset+=.tar.gz
    expected=$(awk -v asset="$asset" '$2 == asset { print $1 }' "$work_dir/SHA256SUMS")
fi
[[ $expected =~ ^[0-9a-f]{64}$ ]] || fail "找不到 $asset 的 SHA-256。"
download="$work_dir/$asset"
curl -fsSL --retry 3 "$release_url/$asset" -o "$download"
(cd "$work_dir" && printf '%s  %s\n' "$expected" "$asset" | sha256sum --check --status) \
    || fail '下载文件的 SHA-256 校验失败。'
if [[ $asset == *.tar.gz ]]; then
    tar --no-same-owner -xzf "$download" -C "$work_dir" oxrift
    download="$work_dir/oxrift"
else
    chmod u+x "$download"
fi
[[ $("$download" --version) == "oxrift ${version#v}" ]] || fail '无法运行当前版本的二进制文件。'

exec 9>/run/lock/oxrift-install.lock
flock -n 9 || fail '另一个安装进程正在运行。'

[[ ! -L $config || -z $panel_interface ]] || fail '不能自动修改符号链接配置。'

if ! id oxrift >/dev/null 2>&1; then
    useradd --system --user-group --no-create-home --shell /usr/sbin/nologin oxrift
fi
if [[ ! -d $config_dir ]]; then
    install -d -m 0750 -o root -g oxrift "$config_dir"
fi
if [[ ! -d $config_dir/.oxrift-cache ]]; then
    install -d -m 0750 -o oxrift -g oxrift "$config_dir/.oxrift-cache"
fi
config_to_check=$config
if [[ ! -e $config || -n $panel_interface ]]; then
    staged_config=$(mktemp "$config_dir/.oxrift.yaml.XXXXXXXX")
    write_config > "$staged_config"
    chgrp oxrift "$staged_config"
    chmod 0640 "$staged_config"
    config_to_check=$staged_config
fi

install -d "${binary%/*}"
staged_binary=$(mktemp "${binary}.XXXXXXXX")
install -m 0755 "$download" "$staged_binary"
runuser -u oxrift -- "$staged_binary" check --config "$config_to_check"
if [[ -n $staged_config ]]; then
    if ! cmp -s "$staged_config" "$config"; then
        mv -fT -- "$staged_config" "$config"
    fi
fi
mv -fT -- "$staged_binary" "$binary"

if [[ ! -e $unit && ! -L $unit ]]; then
    cat > "$work_dir/oxrift.service" <<'UNIT'
[Unit]
Description=Oxrift proxy core
Wants=network-online.target
After=network-online.target

[Service]
Type=exec
User=oxrift
Group=oxrift
WorkingDirectory=/etc/oxrift
ExecStart=/usr/local/bin/oxrift run --config /etc/oxrift/oxrift.yaml
Restart=on-failure
RestartSec=3s
LimitNOFILE=262144
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
UNIT
    install -m 0644 "$work_dir/oxrift.service" "$unit"
fi

systemctl daemon-reload
systemctl enable oxrift.service
systemctl restart oxrift.service
systemctl is-active --quiet oxrift.service
printf 'Oxrift %s 已安装并启动。配置文件：%s\n' "$version" "$config"
