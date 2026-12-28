#!/usr/bin/env bash
set -euo pipefail

fail() {
    printf 'Oxrift 操作失败：%s\n' "$*" >&2
    exit 1
}

version=
panel_interface=
api_host=
api_key=
panel_name=
ids=
id_option=
config_dir=/etc/oxrift
config="$config_dir/oxrift.yaml"
unit=/etc/systemd/system/oxrift.service
binary=/usr/local/bin/oxrift
manager=/usr/local/bin/oxriftctl


manage() {
    local action=${1:-menu} choice
    if (($#)); then shift; fi
    if [[ $action == menu ]]; then
        local -a actions=(edit start stop restart status log enable disable check update version uninstall exit)
        local -a labels=('编辑配置并重启' '启动' '停止' '重启' '查看状态' '查看日志' '开启开机自启' '关闭开机自启' '检查配置' '更新内核' '查看版本' '卸载 Oxrift' '退出')
        local i color
        printf '\033[1;36mOxrift 管理\033[0m\n'
        for i in "${!actions[@]}"; do
            case ${actions[i]} in
                stop|uninstall) color=31 ;;
                edit|restart|update) color=33 ;;
                status|log|check|version|exit) color=36 ;;
                *) color=32 ;;
            esac
            printf '\033[1;%sm%2d. %s\033[0m\n' "$color" "$i" "${labels[i]}"
        done
        read -rp '请选择操作：' choice
        [[ $choice =~ ^([0-9]|1[0-2])$ ]] || fail '无效的选项。'
        action=${actions[choice]}
    fi
    case $action in
        exit) exit 0 ;;
        help|-h|--help)
            echo 'oxriftctl [edit|start|stop|restart|status|log|enable|disable|check|version|update [vX.Y.Z]|uninstall]'
            exit 0 ;;
        version) exec "$binary" --version ;;
        start|stop|restart|status|enable|disable) exec systemctl "$action" oxrift.service ;;
        log|logs) exec journalctl -u oxrift.service -n 100 -f ;;
        check) exec "$binary" check --config "$config" ;;
        update) [[ $# -le 1 && ${1:-} != -* ]] || fail '用法：oxriftctl update [vX.Y.Z]' ;;
        edit)
            local editor
            editor=$(command -v vim || command -v vi) || fail '请安装 vim 或 vi。'
            "$editor" "$config"
            exec systemctl restart oxrift.service ;;
        uninstall)
            printf '是否卸载 Oxrift？\n'
            printf '\033[1;32m1. 不卸载\033[0m\n'
            printf '\033[1;33m2. 卸载（保留配置和缓存）\033[0m\n'
            printf '\033[1;31m3. 卸载（删除全部 Oxrift 安装文件，包括全部配置）\033[0m\n'
            echo "选项 3 会永久删除 $config_dir 下的所有文件，包括证书、私钥和未上报的流量记录。"
            if ! read -rp '请选择 [1]：' choice || [[ $choice != 2 && $choice != 3 ]]; then
                echo '已取消卸载。'
                exit 0
            fi
            exec 9>/run/lock/oxrift-install.lock
            flock -n 9 || fail '安装或更新正在进行中。'
            systemctl disable --now oxrift.service
            rm -f -- "$unit" "$binary" "$manager"
            systemctl daemon-reload
            if [[ $choice == 3 ]]; then
                rm -rf --one-file-system -- "$config_dir"
                echo '已卸载 Oxrift 并删除配置和缓存。'
            else
                echo "已卸载 Oxrift，配置和缓存保留在 $config_dir。"
            fi
            exit 0 ;;
        *) fail '请运行 oxriftctl help 查看命令。' ;;
    esac
}

if [[ ${0##*/} == oxriftctl ]]; then
    [[ $EUID -eq 0 || ${1:-} =~ ^(help|--help|-h|version|status)$ ]] || fail '请用 root 用户运行。'
    manage "$@"
    if (($#)); then shift; fi
fi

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
        *) [[ -z $version ]] || fail '版本参数错误。'
           version=$1
           shift ;;
    esac
done

case $panel_interface in
    '') [[ -z $api_host$api_key$ids$panel_name ]] || fail '请填写 --interface。' ;;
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
    /usr/bin/python3 -I -c 'import yaml' 2>/dev/null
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
    command -v flock >/dev/null || packages+=(util-linux)
    if ! command -v vim >/dev/null && ! command -v vi >/dev/null; then
        if [[ $family == apt ]]; then packages+=(vim-tiny); else packages+=(vim-minimal); fi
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
    PANEL_KEY=$api_key /usr/bin/python3 -I - "$config" "$panel_interface" "$api_host" "$ids" "$panel_name" <<'PY'
import json, os, sys
from pathlib import Path
import yaml

path, kind, url, ids, name = sys.argv[1:]
path = Path(path)
source = path.read_bytes().decode("utf-8") if path.exists() else "schema_version: 2\n"
key = os.environ["PANEL_KEY"]
numbers = list(dict.fromkeys(ids.split(",")))
field = {"xbnode":"machine_id", "ppanel":"server_ids", "v2node":"node_ids"}[kind]
secret = "secret_key" if kind == "ppanel" else "token"
def parse(text):
    try:
        return yaml.load(text, Loader=yaml.BaseLoader)
    except yaml.YAMLError:
        sys.exit("无法读取 YAML，请检查主配置格式")

data = parse(source)
if not isinstance(data, dict) or not isinstance(data.get("remote_configs", {}), dict):
    sys.exit("主配置和 remote_configs 必须是映射")
bindings = data.setdefault("remote_configs", {})
for panel in bindings.values():
    if not isinstance(panel, dict):
        sys.exit("已有面板配置格式错误")
    if panel.get("interface") != kind or str(panel.get("url")).rstrip("/") != url.rstrip("/"):
        continue
    previous = panel.get(field, [])
    if kind == "xbnode":
        previous = [previous]
    if panel.get(secret) != key and set(numbers).intersection(previous):
        print("已有 ID 的密钥不同，保留原密钥；如需更换请使用 oxriftctl edit", file=sys.stderr)
    numbers = [number for number in numbers if number not in previous]
if not numbers:
    sys.stdout.buffer.write(source.encode("utf-8"))
    sys.exit()

fields = {"interface": kind, "url": url, secret: key, field: numbers}
if kind == "xbnode":
    fields.update(mode="machine", machine_id=ids)

taken = set(bindings) | set(data.get("config_files", {}))
base = name or "panel"
name = base
n = 1
while name in taken:
    n += 1
    name = base + "_" + str(n)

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
    i = max(int(source.startswith("\ufeff")), mark.index - mark.column)
    pad = " " * mark.column
    snippet = ""
    if remote is None:
        snippet = pad + "remote_configs:\n"
        pad += "  "
    snippet += pad + entry + "\n" + "".join(pad + "  " + p + "\n" for p in pairs)
if "\r\n" in source:
    snippet = snippet.replace("\n", "\r\n")
result = source[:i] + snippet + source[i:]
bindings[name] = fields
if parse(result) != data:
    sys.exit("无法安全追加，请使用 oxriftctl edit")
sys.stdout.buffer.write(result.encode("utf-8"))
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
for command in curl sha256sum systemctl flock awk; do
    command -v "$command" >/dev/null || fail "缺少命令 $command。"
done

work_dir=$(mktemp -d)
staged_binary=
staged_manager=
staged_config=
cleanup() {
    rm -rf -- "$work_dir"
    if [[ -n $staged_manager ]]; then rm -f -- "$staged_manager"; fi
    if [[ -n $staged_binary ]]; then
        rm -f -- "$staged_binary"
    fi
    if [[ -n $staged_config ]]; then
        rm -f -- "$staged_config"
    fi
}
trap cleanup EXIT

exec 9>/run/lock/oxrift-install.lock
flock 9

[[ ! -L $config || -z $panel_interface ]] || fail '不能自动修改符号链接配置。'

repository=https://github.com/hajidishu/oxrift
if [[ -z $version ]]; then
    latest=$(curl -fsSL --retry 3 -o /dev/null -w '%{url_effective}' "$repository/releases/latest")
    version=${latest##*/}
fi
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail '版本格式应为 v0.0.1。'
release_url="$repository/releases/download/$version"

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

if [[ ! -d $config_dir ]]; then
    install -d -m 0700 "$config_dir"
fi
config_to_check=$config
if [[ ! -e $config || -n $panel_interface ]]; then
    staged_config=$(mktemp "$config_dir/.oxrift.yaml.XXXXXXXX")
    write_config > "$staged_config"
    config_to_check=$staged_config
fi

install -d "${binary%/*}"
staged_binary=$(mktemp "${binary}.XXXXXXXX")
install -m 0755 "$download" "$staged_binary"
"$staged_binary" check --config "$config_to_check"
if [[ ! $0 -ef $manager ]]; then
    staged_manager=$(mktemp "${manager}.XXXXXXXX")
    install -m 0755 -- "$0" "$staged_manager"
fi
if [[ -n $staged_config ]]; then
    if ! cmp -s "$staged_config" "$config"; then
        if [[ -f $config && -f $unit ]] && grep -qE '^User=[^[:space:]]+' "$unit"; then
            chown --reference="$config" "$staged_config"
            chmod --reference="$config" "$staged_config"
        fi
        mv -fT -- "$staged_config" "$config"
    fi
fi
mv -fT -- "$staged_binary" "$binary"
if [[ -n $staged_manager ]]; then
    mv -fT -- "$staged_manager" "$manager"
fi

cat > "$work_dir/oxrift.service" <<'UNIT'
[Unit]
Description=Oxrift proxy core
Wants=network-online.target
After=network-online.target

[Service]
Type=exec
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
# Migrate only the original installer unit. Leave administrator units alone.
if [[ ! -L $unit ]] && { [[ ! -e $unit ]] || cmp -s "$unit" <(sed '/^Type=exec$/a User=oxrift\nGroup=oxrift' "$work_dir/oxrift.service"); }; then
    if [[ -e $unit ]]; then
        systemctl stop oxrift.service
        if [[ -d $config_dir/.oxrift-cache && ! -L $config_dir/.oxrift-cache ]]; then
            chown -hR root:root "$config_dir/.oxrift-cache"
        fi
        chmod 0700 "$config_dir"
        if [[ ! -L $config ]]; then
            chown root:root "$config"
            chmod 0600 "$config"
        fi
    fi
    install -m 0644 "$work_dir/oxrift.service" "$unit"
fi

systemctl daemon-reload
systemctl enable oxrift.service
systemctl restart oxrift.service
systemctl is-active --quiet oxrift.service
printf 'Oxrift %s 已安装并启动。运行 oxriftctl 管理服务。配置文件：%s\n' "$version" "$config"
