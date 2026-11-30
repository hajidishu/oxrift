#!/usr/bin/env bash
set -euo pipefail

fail() {
    printf 'Oxrift 安装失败：%s\n' "$*" >&2
    exit 1
}

[[ $EUID -eq 0 ]] || fail '请用 root 用户运行。'
[[ $(uname -s) == Linux && -d /run/systemd/system ]] || fail '需要运行 systemd 的 Linux 系统。'

case $(uname -m) in
    x86_64) archive=oxrift-linux-amd64.tar.gz ;;
    aarch64) archive=oxrift-linux-arm64.tar.gz ;;
    *) fail '支持 x86_64 和 aarch64。' ;;
esac

for command in curl tar sha256sum systemctl useradd runuser; do
    command -v "$command" >/dev/null || fail "缺少命令 $command。"
done

repository=https://github.com/hajidishu/oxrift
version=${1:-}
if [[ -z $version ]]; then
    latest=$(curl -fsSL --retry 3 -o /dev/null -w '%{url_effective}' "$repository/releases/latest")
    version=${latest##*/}
fi
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail '版本格式应为 v0.0.1。'
release_url="$repository/releases/download/$version"

work_dir=$(mktemp -d)
staged_binary=
cleanup() {
    rm -rf -- "$work_dir"
    if [[ -n $staged_binary ]]; then
        rm -f -- "$staged_binary"
    fi
}
trap cleanup EXIT

curl -fsSL --retry 3 "$release_url/$archive" -o "$work_dir/$archive"
curl -fsSL --retry 3 "$release_url/SHA256SUMS" -o "$work_dir/SHA256SUMS"
expected=$(awk -v archive="$archive" '$2 == archive { print $1 }' "$work_dir/SHA256SUMS")
[[ $expected =~ ^[0-9a-f]{64}$ ]] || fail "找不到 $archive 的 SHA-256。"
(cd "$work_dir" && printf '%s  %s\n' "$expected" "$archive" | sha256sum --check --status) \
    || fail '安装包的 SHA-256 校验失败。'
tar --no-same-owner -xzf "$work_dir/$archive" -C "$work_dir"
[[ $("$work_dir/oxrift" --version) == "oxrift ${version#v}" ]] || fail '无法运行当前版本的二进制文件。'

config_dir=/etc/oxrift
config="$config_dir/oxrift.yaml"
unit=/etc/systemd/system/oxrift.service
doc_dir=/usr/local/share/doc/oxrift
binary=/usr/local/bin/oxrift

if ! id oxrift >/dev/null 2>&1; then
    useradd --system --user-group --no-create-home --shell /usr/sbin/nologin oxrift
fi
if [[ ! -d $config_dir ]]; then
    install -d -m 0750 -o root -g oxrift "$config_dir"
fi
if [[ ! -d $config_dir/.oxrift-cache ]]; then
    install -d -m 0750 -o oxrift -g oxrift "$config_dir/.oxrift-cache"
fi
if [[ ! -e $config && ! -L $config ]]; then
    printf 'schema_version: 2\n' > "$work_dir/oxrift.yaml"
    install -m 0640 -o root -g oxrift "$work_dir/oxrift.yaml" "$config"
fi

install -d "${binary%/*}"
staged_binary=$(mktemp "${binary}.XXXXXXXX")
install -m 0755 "$work_dir/oxrift" "$staged_binary"
runuser -u oxrift -- "$staged_binary" check --config "$config"
install -d -m 0755 "$doc_dir"
install -m 0644 "$work_dir/LICENSE" "$work_dir/README.md" "$doc_dir/"
cp -R "$work_dir/third-party-licenses" "$doc_dir/"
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
