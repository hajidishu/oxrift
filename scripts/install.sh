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
root=${OXRIFT_ROOT:-}
local_mode=0
if [[ -n $root ]]; then
    local_mode=1
    config_dir=${OXRIFT_CONFIG_DIR:-$root/etc/oxrift}
    config="$config_dir/oxrift.yaml"
    unit=${OXRIFT_UNIT:-$root/etc/systemd/system/oxrift.service}
    binary=${OXRIFT_BINARY:-$root/usr/local/bin/oxrift}
    manager=${OXRIFT_MANAGER:-$root/usr/local/bin/oxriftctl}
    lock_file=${OXRIFT_LOCK:-$root/run/lock/oxrift-install.lock}
else
    config_dir=${OXRIFT_CONFIG_DIR:-/etc/oxrift}
    config="$config_dir/oxrift.yaml"
    unit=${OXRIFT_UNIT:-/etc/systemd/system/oxrift.service}
    binary=${OXRIFT_BINARY:-/usr/local/bin/oxrift}
    manager=${OXRIFT_MANAGER:-/usr/local/bin/oxriftctl}
    lock_file=${OXRIFT_LOCK:-/run/lock/oxrift-install.lock}
fi
backup_root="$config_dir/backups"
repository=${OXRIFT_REPOSITORY:-https://github.com/peter2186668355/YQnode}
api_key_from_env=${OXRIFT_API_KEY+x}

acquire_lock() {
    local mode=${1:-}
    mkdir -p "${lock_file%/*}"
    exec 9>"$lock_file"
    if command -v flock >/dev/null 2>&1; then
        if [[ $mode == nonblocking ]]; then
            flock -n 9 || fail '安装或更新正在进行中。'
        else
            flock 9
        fi
    fi
}

print_traffic_residue() {
    local base="$config_dir/.oxrift-cache/traffic" file
    local -a unconfirmed=() ready=()
    local uc=0 rc=0
    if [[ -d $base ]]; then
        while IFS= read -r -d '' file; do
            unconfirmed+=("$file")
            uc=$((uc + 1))
        done < <(find "$base" -type f -name '*.unconfirmed.json' -print0 2>/dev/null)
        while IFS= read -r -d '' file; do
            ready+=("$file")
            rc=$((rc + 1))
        done < <(find "$base" -type f -name '*.ready.json' -print0 2>/dev/null)
    fi
    if ((uc == 0 && rc == 0)); then
        return 0
    fi
    printf '\033[1;33m[流量批次提醒] 发现 %d 份未确认批次（.unconfirmed.json）和 %d 份待发批次（.ready.json）。\033[0m\n' "$uc" "$rc"
    printf '  流量缓存目录：%s\n' "$base"
    for file in ${unconfirmed[@]+"${unconfirmed[@]}"}; do
        printf '  未确认：%s\n' "$file"
    done
    for file in ${ready[@]+"${ready[@]}"}; do
        printf '  待发：%s\n' "$file"
    done
    printf '  请人工核对面板流量后再处理；这些批次不会被自动删除或重放，严禁盲目重放 .unconfirmed.json 以免重复计费。\n'
    return 0
}

is_custom_version() {
    [[ $1 =~ ^v[0-9]+\.[0-9]+\.[0-9]+-xb\.[0-9]+$ ]]
}

current_version() {
    if [[ -x $binary ]]; then
        "$binary" --version 2>/dev/null || true
    fi
}

restart_service() {
    if ((local_mode)); then
        if [[ -n ${OXRIFT_DRILL_ON_RESTART_WRITE_READY:-} ]]; then
            mkdir -p "${OXRIFT_DRILL_ON_RESTART_WRITE_READY%/*}" || return 1
            printf '{"7":[555,666]}\n' > "$OXRIFT_DRILL_ON_RESTART_WRITE_READY" || return 1
        fi
        if [[ ${OXRIFT_DRILL_FAIL_RESTART:-0} == 1 ]]; then
            printf '本地演练模式：模拟重启失败（OXRIFT_DRILL_FAIL_RESTART=1）。\n' >&2
            return 1
        fi
        printf '本地演练模式：跳过 systemctl restart oxrift.service。\n'
        return 0
    fi
    systemctl daemon-reload || return 1
    systemctl enable oxrift.service || return 1
    systemctl restart oxrift.service || return 1
    systemctl is-active --quiet oxrift.service || return 1
    sleep 2
    systemctl is-active --quiet oxrift.service || return 1
    return 0
}

backup_state() {
    local label=${1:-manual} stamp dir
    stamp=$(date -u +%Y%m%dT%H%M%SZ) || return 1
    mkdir -p "$backup_root" || return 1
    dir=$(mktemp -d "$backup_root/${stamp}-${label}-XXXXXX") || return 1
    if [[ -f $config ]]; then cp -p "$config" "$dir/oxrift.yaml" || return 1; fi
    if [[ -f $binary ]]; then cp -p "$binary" "$dir/oxrift" || return 1; fi
    if [[ -f $manager ]]; then cp -p "$manager" "$dir/oxriftctl" || return 1; fi
    if [[ -f $unit ]]; then cp -p "$unit" "$dir/oxrift.service" || return 1; fi
    current_version > "$dir/version" || return 1
    printf '%s\n' "$dir"
}

restore_backup() {
    local source=$1
    local staged_config= staged_binary= staged_manager= staged_unit=
    local check_bin= check_cfg=
    if [[ ! -d $source ]]; then
        printf 'Oxrift 操作失败：找不到备份目录：%s\n' "$source" >&2
        return 1
    fi
    if [[ -f $source/oxrift.yaml ]]; then
        install -d -m 0700 "$config_dir" || return 1
        staged_config=$(mktemp "$config_dir/.oxrift.yaml.XXXXXXXX") || return 1
        cp -p "$source/oxrift.yaml" "$staged_config" || {
            rm -f -- "$staged_config" "$staged_binary" "$staged_manager" "$staged_unit"
            return 1
        }
    fi
    if [[ -f $source/oxrift ]]; then
        install -d "${binary%/*}" || {
            rm -f -- "$staged_config" "$staged_binary" "$staged_manager" "$staged_unit"
            return 1
        }
        staged_binary=$(mktemp "${binary}.XXXXXXXX") || {
            rm -f -- "$staged_config" "$staged_binary" "$staged_manager" "$staged_unit"
            return 1
        }
        install -m 0755 "$source/oxrift" "$staged_binary" || {
            rm -f -- "$staged_config" "$staged_binary" "$staged_manager" "$staged_unit"
            return 1
        }
    fi
    if [[ -f $source/oxriftctl ]]; then
        install -d "${manager%/*}" || {
            rm -f -- "$staged_config" "$staged_binary" "$staged_manager" "$staged_unit"
            return 1
        }
        staged_manager=$(mktemp "${manager}.XXXXXXXX") || {
            rm -f -- "$staged_config" "$staged_binary" "$staged_manager" "$staged_unit"
            return 1
        }
        install -m 0755 "$source/oxriftctl" "$staged_manager" || {
            rm -f -- "$staged_config" "$staged_binary" "$staged_manager" "$staged_unit"
            return 1
        }
    fi
    if [[ -f $source/oxrift.service ]]; then
        install -d "${unit%/*}" || {
            rm -f -- "$staged_config" "$staged_binary" "$staged_manager" "$staged_unit"
            return 1
        }
        staged_unit=$(mktemp "${unit}.XXXXXXXX") || {
            rm -f -- "$staged_config" "$staged_binary" "$staged_manager" "$staged_unit"
            return 1
        }
        install -m 0644 "$source/oxrift.service" "$staged_unit" || {
            rm -f -- "$staged_config" "$staged_binary" "$staged_manager" "$staged_unit"
            return 1
        }
    fi
    if [[ -n $staged_binary ]]; then
        check_bin=$staged_binary
    elif [[ -x $binary ]]; then
        check_bin=$binary
    fi
    if [[ -n $staged_config ]]; then
        check_cfg=$staged_config
    elif [[ -f $config ]]; then
        check_cfg=$config
    fi
    if [[ -n $check_cfg ]]; then
        if [[ -z $check_bin ]]; then
            rm -f -- "$staged_config" "$staged_binary" "$staged_manager" "$staged_unit"
            printf 'Oxrift 操作失败：回滚预校验失败：找不到可用于校验的二进制。\n' >&2
            return 1
        fi
        if ! "$check_bin" check --config "$check_cfg"; then
            rm -f -- "$staged_config" "$staged_binary" "$staged_manager" "$staged_unit"
            printf 'Oxrift 操作失败：回滚预校验失败：备份中的配置无法通过内核检查，未覆盖线上文件。\n' >&2
            return 1
        fi
    fi
    if [[ -n $staged_config ]]; then
        mv -f "$staged_config" "$config" || {
            rm -f -- "$staged_config" "$staged_binary" "$staged_manager" "$staged_unit"
            return 1
        }
        staged_config=
    fi
    if [[ -n $staged_binary ]]; then
        mv -f "$staged_binary" "$binary" || {
            rm -f -- "$staged_binary" "$staged_manager" "$staged_unit"
            return 1
        }
        staged_binary=
    fi
    if [[ -n $staged_manager ]]; then
        mv -f "$staged_manager" "$manager" || {
            rm -f -- "$staged_manager" "$staged_unit"
            return 1
        }
        staged_manager=
    fi
    if [[ -n $staged_unit ]]; then
        mv -f "$staged_unit" "$unit" || {
            rm -f -- "$staged_unit"
            return 1
        }
        staged_unit=
    fi
    if [[ -f $unit && ! -L $unit ]] && (( ! local_mode )); then
        systemctl daemon-reload || return 1
    fi
    restart_service || return 1
    printf '已回滚到备份：%s\n' "$source"
}

latest_backup() {
    [[ -d $backup_root ]] || fail "没有可用的备份目录：$backup_root"
    local latest
    latest=$(ls -1dt "$backup_root"/*/ 2>/dev/null | head -n 1 || true)
    [[ -n $latest ]] || fail "没有可用的备份：$backup_root"
    printf '%s' "${latest%/}"
}

resolve_backup() {
    local name=${1:-}
    if [[ -z $name ]]; then
        latest_backup
    elif [[ -d $name ]]; then
        printf '%s' "$name"
    elif [[ -d $backup_root/$name ]]; then
        printf '%s' "$backup_root/$name"
    else
        fail "找不到备份：$name"
    fi
}

manage() {
    local action=${1:-menu} choice
    if (($#)); then shift; fi
    if [[ $action == menu ]]; then
        local -a actions=(edit start stop restart status log enable disable check update version backup rollback uninstall exit)
        local -a labels=('编辑配置并重启' '启动' '停止' '重启' '查看状态' '查看日志' '开启开机自启' '关闭开机自启' '检查配置' '更新内核/升级' '查看版本' '备份配置与程序' '回滚到上一份备份' '卸载 Oxrift' '退出')
        local i color
        printf '\033[1;36mOxrift 管理\033[0m\n'
        for i in "${!actions[@]}"; do
            case ${actions[i]} in
                stop|uninstall) color=31 ;;
                edit|restart|update|rollback) color=33 ;;
                status|log|check|version|exit) color=36 ;;
                *) color=32 ;;
            esac
            printf '\033[1;%sm%2d. %s\033[0m\n' "$color" "$i" "${labels[i]}"
        done
        read -rp '请选择操作：' choice
        [[ $choice =~ ^([0-9]|1[0-4])$ ]] || fail '无效的选项。'
        action=${actions[choice]}
    fi
    case $action in
        exit) exit 0 ;;
        help|-h|--help)
            echo 'oxriftctl [edit|start|stop|restart|status|log|enable|disable|check|version|update [vX.Y.Z-xb.N]|backup|rollback [备份名]|traffic-status|disable-node 绑定 节点ID|enable-node 绑定 节点ID|unbind 绑定|uninstall]'
            exit 0 ;;
        version) exec "$binary" --version ;;
        start|stop|restart|enable|disable)
            if ((local_mode)); then
                echo "本地演练模式：跳过 systemctl $action oxrift.service。"
                exit 0
            fi
            exec systemctl "$action" oxrift.service ;;
        status)
            print_traffic_residue
            if ((local_mode)); then
                echo '本地演练模式：跳过 systemctl status oxrift.service。'
                exit 0
            fi
            exec systemctl status oxrift.service ;;
        log|logs)
            if ((local_mode)); then
                echo '本地演练模式：没有 systemd journal。'
                exit 0
            fi
            exec journalctl -u oxrift.service -n 100 -f ;;
        traffic-status)
            print_traffic_residue
            exit 0 ;;
        check)
            print_traffic_residue
            exec "$binary" check --config "$config" ;;
        backup)
            [[ $# -eq 0 ]] || fail '用法：oxriftctl backup'
            acquire_lock
            print_traffic_residue
            local path
            path=$(backup_state manual)
            printf '备份已创建：%s\n' "$path"
            exit 0 ;;
        rollback)
            [[ $# -le 1 && ${1:-} != -* ]] || fail '用法：oxriftctl rollback [备份名]'
            acquire_lock
            local target
            target=$(resolve_backup "${1:-}")
            restore_backup "$target" || fail '回滚失败，请人工检查服务状态。'
            exit 0 ;;
        disable-node|enable-node)
            [[ $# -eq 2 && -n $1 && -n $2 ]] || fail "用法：oxriftctl $action 绑定名 节点ID"
            [[ -f $config ]] || fail "配置文件不存在：$config"
            acquire_lock
            local backup
            backup=$(backup_state "$action") || fail '修改前备份失败，已中止操作，未修改配置。'
            [[ -n $backup && -d $backup ]] || fail '修改前备份失败，已中止操作，未修改配置。'
            printf '修改前已备份到：%s\n' "$backup"
            if [[ $action == disable-node ]]; then
                "$binary" config disable-node --config "$config" --binding "$1" --node-id "$2" || fail '本地停用节点失败。'
            else
                "$binary" config enable-node --config "$config" --binding "$1" --node-id "$2" || fail '本地启用节点失败。'
            fi
            if ! restart_service; then
                if [[ $action == disable-node ]]; then
                    print_traffic_residue
                fi
                fail '重启服务失败。'
            fi
            if [[ $action == disable-node ]]; then
                print_traffic_residue
            fi
            exit 0 ;;
        unbind)
            [[ $# -eq 1 && -n $1 ]] || fail '用法：oxriftctl unbind 绑定名'
            [[ -f $config ]] || fail "配置文件不存在：$config"
            acquire_lock
            local backup
            backup=$(backup_state "unbind") || fail '修改前备份失败，已中止操作，未修改配置。'
            [[ -n $backup && -d $backup ]] || fail '修改前备份失败，已中止操作，未修改配置。'
            printf '修改前已备份到：%s\n' "$backup"
            "$binary" config unbind --config "$config" --name "$1" || fail '解绑面板失败。'
            if ! restart_service; then
                print_traffic_residue
                fail '重启服务失败。'
            fi
            print_traffic_residue
            exit 0 ;;
        update)
            [[ $# -le 1 && ${1:-} != -* ]] || fail '用法：oxriftctl update [vX.Y.Z-xb.N]'
            local target=${1:-}
            [[ -x $manager ]] || fail "找不到管理脚本：$manager"
            exec env OXRIFT_AS_INSTALLER=1 bash "$manager" ${target:+"$target"} ;;
        edit)
            acquire_lock
            local editor
            editor=$(command -v vim || command -v vi) || fail '请安装 vim 或 vi。'
            "$editor" "$config"
            restart_service || fail '重启服务失败。'
            exit 0 ;;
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
            acquire_lock nonblocking
            if (( ! local_mode )); then
                systemctl disable --now oxrift.service
            fi
            rm -f -- "$unit" "$binary" "$manager"
            if (( ! local_mode )); then
                systemctl daemon-reload
            fi
            if [[ $choice == 3 ]]; then
                if [[ $(uname -s) == Linux ]]; then
                    rm -rf --one-file-system -- "$config_dir"
                else
                    rm -rf -- "$config_dir"
                fi
                echo '已卸载 Oxrift 并删除配置和缓存。'
            else
                echo "已卸载 Oxrift，配置和缓存保留在 $config_dir。"
            fi
            exit 0 ;;
        *) fail '请运行 oxriftctl help 查看命令。' ;;
    esac
}

if [[ ${0##*/} == oxriftctl && -z ${OXRIFT_AS_INSTALLER:-} ]]; then
    if (( ! local_mode )); then
        [[ $EUID -eq 0 || ${1:-} =~ ^(help|--help|-h|version|status)$ ]] || fail '请用 root 用户运行。'
    fi
    manage "$@"
    exit 0
fi

while (($#)); do
    case $1 in
        --interface|--api-host|--api-key|--name|--node-id|--machine-id|--server-id|--repository)
            [[ -n ${2:-} ]] || fail "$1 需要填写值。"
            case $1 in
                --interface) panel_interface=$2 ;;
                --api-host) api_host=$2 ;;
                --api-key) api_key=$2 ;;
                --name) panel_name=$2 ;;
                --repository) repository=$2 ;;
                *) [[ -z $id_option ]] || fail '请只填写一次 ID 参数。'
                   id_option=$1
                   ids=$2 ;;
            esac
            shift 2
            ;;
        -h|--help)
            echo 'bash install.sh [vX.Y.Z-xb.N] [--repository 发布源URL] [--interface 接口 --api-host 地址 --api-key 密钥 --name 名称 ID参数]'
            echo 'v2node --node-id 12,13 | xbnode --node-id 12,13（普通节点） | xbnode --machine-id 7（机器模式） | ppanel --server-id 3,4'
            echo '默认发布源：https://github.com/peter2186668355/YQnode（可用 --repository 或 OXRIFT_REPOSITORY 覆盖，支持本地 file:// 目录）。'
            echo '未传 --api-key 时会在终端隐藏输入；也可用环境变量 OXRIFT_API_KEY。'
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
    xbnode) [[ $id_option == --node-id || ( $id_option == --machine-id && $ids != *,* ) ]] || fail 'XBNode 普通节点需要 --node-id（可多个），机器模式需要单个 --machine-id。' ;;
    ppanel) [[ $id_option == --server-id ]] || fail 'PPanel 需要 --server-id。' ;;
    *) fail '支持 v2node、xbnode 和 ppanel。' ;;
esac
if [[ -n $panel_interface ]]; then
    if [[ -z $api_key && -n ${OXRIFT_API_KEY+x} ]]; then
        api_key=$OXRIFT_API_KEY
    fi
    if [[ -z $api_key && -z $api_host ]]; then
        fail '请提供 --api-host 和 --api-key。'
    fi
    if [[ -z $api_key ]]; then
        [[ -n $api_host && -n $ids ]] || fail '请提供 --api-host、ID 和 --api-key。'
        if [[ -r /dev/tty ]]; then
            IFS= read -rsp '请输入面板通讯密钥（输入不回显）：' api_key </dev/tty || true
            printf '\n' >&2
        elif [[ -t 0 ]]; then
            IFS= read -rsp '请输入面板通讯密钥（输入不回显）：' api_key || true
            printf '\n' >&2
        else
            fail '请提供 --api-key 或 OXRIFT_API_KEY；隐藏输入需要交互终端。'
        fi
        [[ -n $api_key ]] || fail '未输入通讯密钥。'
    fi
    [[ -n $api_host ]] || fail '请提供 --api-host。'
    [[ -n $ids ]] || fail '请提供 ID 参数。'
    [[ $api_host$api_key != *[[:cntrl:]]* ]] || fail '地址和密钥不能包含控制字符。'
    [[ -z $panel_name || $panel_name =~ ^[a-zA-Z_][a-zA-Z0-9_-]*$ ]] || fail '请使用字母或下划线开头的名称，可含数字和短横线。'
    [[ $ids =~ ^[1-9][0-9]*(,[1-9][0-9]*)*$ ]] || fail 'ID 必须是正整数，多个 ID 用英文逗号分隔。'
fi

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
}

if (( ! local_mode )); then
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
else
    case $(uname -s):$(uname -m) in
        Linux:x86_64|Linux:amd64) asset=oxrift-linux-amd64 ;;
        Linux:aarch64|Linux:arm64) asset=oxrift-linux-arm64 ;;
        Darwin:x86_64) asset=oxrift-macos-amd64 ;;
        Darwin:arm64) asset=oxrift-macos-arm64 ;;
        *) fail '支持 Linux/Darwin 的 x86_64 和 arm64。' ;;
    esac
    for command in curl sha256sum awk; do
        command -v "$command" >/dev/null || fail "缺少命令 $command。"
    done
fi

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

acquire_lock

[[ ! -L $config || -z $panel_interface ]] || fail '不能自动修改符号链接配置。'

repository=${repository%/}
if [[ ${OXRIFT_ALLOW_UPSTREAM:-0} != 1 ]]; then
    case ${repository%.git} in
        https://github.com/hajidishu/oxrift|http://github.com/hajidishu/oxrift)
            fail '拒绝从官方上游仓库 hajidishu/oxrift 下载二进制，避免误装原版或覆盖定制版。请使用定制发布源（默认 https://github.com/peter2186668355/YQnode 或 --repository / OXRIFT_REPOSITORY）；如确需安装原版请显式设置 OXRIFT_ALLOW_UPSTREAM=1。'
            ;;
    esac
fi

if [[ -z $version ]]; then
    latest=$(curl -fsSL --retry 3 -o /dev/null -w '%{url_effective}' "$repository/releases/latest") ||
        fail '无法查询最新版本，请显式指定版本（如 v0.0.7-xb.1）或通过 --repository / OXRIFT_REPOSITORY 指定发布源。'
    version=${latest##*/}
fi
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-xb\.[0-9]+)?$ ]] || fail '版本格式应为 v0.0.1 或 v0.0.1-xb.1。'
if ! is_custom_version "$version" && [[ ${OXRIFT_ALLOW_UPSTREAM:-0} != 1 ]]; then
    fail "拒绝安装非定制版本 $version，避免误装原版或覆盖定制版。请使用带 -xb.N 后缀的定制版本（默认发布源 https://github.com/peter2186668355/YQnode，可用 --repository / OXRIFT_REPOSITORY 覆盖）；如确需安装原版请设置 OXRIFT_ALLOW_UPSTREAM=1。"
fi
release_url="$repository/releases/download/$version"

curl -fsSL --retry 3 "$release_url/SHA256SUMS" -o "$work_dir/SHA256SUMS" || fail '无法下载 SHA256SUMS。'
expected=$(awk -v asset="$asset" '$2 == asset { print $1 }' "$work_dir/SHA256SUMS")
if [[ -z $expected && $version == v0.0.1* ]]; then
    command -v tar >/dev/null || fail '安装旧版压缩包需要 tar。'
    asset+=.tar.gz
    expected=$(awk -v asset="$asset" '$2 == asset { print $1 }' "$work_dir/SHA256SUMS")
fi
[[ $expected =~ ^[0-9a-f]{64}$ ]] || fail "找不到 $asset 的 SHA-256。"
download="$work_dir/$asset"
curl -fsSL --retry 3 "$release_url/$asset" -o "$download" || fail "无法下载 $asset。"
actual=$(sha256sum "$download" | awk '{print $1}')
[[ $actual == "$expected" ]] || fail '下载文件的 SHA-256 校验失败。'
if [[ $asset == *.tar.gz ]]; then
    tar --no-same-owner -xzf "$download" -C "$work_dir" oxrift
    download="$work_dir/oxrift"
else
    chmod u+x "$download"
fi
expected_version=${version#v}
[[ $("$download" --version) == "oxrift $expected_version" ]] || fail '无法运行当前版本的二进制文件或版本与目标不一致。'
if is_custom_version "$version" && [[ $("$download" --version) != *-xb.* ]]; then
    fail '定制版本二进制缺少 -xb 后缀标识。'
fi

if [[ ! -d $config_dir ]]; then
    install -d -m 0700 "$config_dir"
fi
backup_path=
if [[ -f $config || -f $binary || -f $manager || -f $unit ]]; then
    backup_path=$(backup_state pre-install)
    printf '已备份现有安装：%s\n' "$backup_path"
fi

config_to_check=$config
if [[ ! -e $config || -n $panel_interface ]]; then
    staged_config=$(mktemp "$config_dir/.oxrift.yaml.XXXXXXXX")
    if [[ -f $config ]]; then
        cat -- "$config" > "$staged_config"
    else
        printf 'schema_version: 2\n' > "$staged_config"
    fi
    if [[ -n $panel_interface ]]; then
        printf '%s' "$api_key" | "$download" config add --config "$staged_config" \
            --interface "$panel_interface" --api-host "$api_host" "$id_option" "$ids" \
            --name "${panel_name:-panel}" --api-key-stdin \
            || fail '无法追加面板，请检查配置并确认目标版本支持 config add（xbnode --node-id 为定制版功能）。'
    fi
    config_to_check=$staged_config
fi

install -d "${binary%/*}"
staged_binary=$(mktemp "${binary}.XXXXXXXX")
install -m 0755 "$download" "$staged_binary"
"$staged_binary" check --config "$config_to_check" || fail '内核配置校验失败。'
if [[ ! $0 -ef $manager ]]; then
    staged_manager=$(mktemp "${manager}.XXXXXXXX")
    install -m 0755 "$0" "$staged_manager"
fi
if [[ -n $staged_config ]]; then
    if ! cmp -s "$staged_config" "$config"; then
        if [[ -f $config && -f $unit ]] && grep -qE '^User=[^[:space:]]+' "$unit"; then
            chown --reference="$config" "$staged_config" 2>/dev/null || true
            chmod --reference="$config" "$staged_config" 2>/dev/null || true
        fi
        mv -f "$staged_config" "$config"
    fi
fi
mv -f "$staged_binary" "$binary"
if [[ -n $staged_manager ]]; then
    mv -f "$staged_manager" "$manager"
fi

install -d "${unit%/*}"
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
if [[ -n $root ]]; then
    sed -i.bak \
        -e "s|WorkingDirectory=/etc/oxrift|WorkingDirectory=$config_dir|" \
        -e "s|/usr/local/bin/oxrift run --config /etc/oxrift/oxrift.yaml|$binary run --config $config|" \
        "$work_dir/oxrift.service"
    rm -f "$work_dir/oxrift.service.bak"
fi
# Migrate only the original installer unit. Leave administrator units alone.
if (( ! local_mode )); then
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
else
    if [[ ! -e $unit ]]; then
        install -m 0644 "$work_dir/oxrift.service" "$unit"
    fi
fi

if ! restart_service; then
    if [[ -n $backup_path && -d $backup_path ]]; then
        printf '服务重启或启动检查失败，正在自动回滚到升级前备份：%s\n' "$backup_path" >&2
        if (
            if [[ ${OXRIFT_DRILL_FAIL_ROLLBACK_RESTART:-0} == 1 ]]; then
                OXRIFT_DRILL_FAIL_RESTART=1
            else
                unset OXRIFT_DRILL_FAIL_RESTART
            fi
            restore_backup "$backup_path"
        ); then
            printf '服务启动失败，已自动恢复备份：%s\n' "$backup_path" >&2
        else
            printf '自动回滚失败，请人工检查服务状态并执行：oxriftctl rollback %s\n' "$(basename "$backup_path")" >&2
        fi
        exit 1
    fi
    fail '服务重启失败，且没有可用备份可自动回滚。'
fi
printf 'Oxrift %s 已安装%s。运行 oxriftctl 管理服务。配置文件：%s\n' "$version" "$( ((local_mode)) && echo '（本地演练模式，未启动 systemd）' || echo '并启动' )" "$config"
