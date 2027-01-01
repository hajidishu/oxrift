#!/usr/bin/env bash
# Local install/upgrade/backup/rollback drill for Xboard node mode in an
# isolated OXRIFT_ROOT temp directory. Uses a local file:// release directory
# and a host-built binary; does not touch system directories or network.
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
cd "$repo"
log() { printf '[install-drill] %s\n' "$*"; }
fail() { printf '[install-drill] FAILED: %s\n' "$*" >&2; exit 1; }

work=$(mktemp -d "${TMPDIR:-/tmp}/oxrift-install-drill-XXXXXX")
root="$work/root"
release="$work/release"
dist="$work/dist"
mkdir -p "$root" "$release" "$dist"
cleanup() { rm -rf -- "$work"; }
trap cleanup EXIT

package_release() {
    local version=$1
    local out=$work/release-build-$version
    rm -rf "$out"
    log "building and packaging host dev binary for v$version via package-release.sh"
    bash scripts/build-release.sh --version "$version" --profile dev --out-dir "$out" >/dev/null
    bash scripts/package-release.sh --version "$version" --input-dir "$out" --out-dir "$out" >/dev/null
    [[ -s $out/SHA256SUMS ]] || fail 'package-release did not produce aggregate SHA256SUMS'
    (cd "$out" && sha256sum -c SHA256SUMS >/dev/null) || fail 'package-release aggregate SHA256SUMS verification failed'
    local platform asset archive unpacked
    platform=$(tr -d '\r\n' < "$out/PLATFORM")
    case $platform in
        linux-amd64) asset=oxrift-linux-amd64 ;;
        linux-arm64) asset=oxrift-linux-arm64 ;;
        macos-amd64) asset=oxrift-macos-amd64 ;;
        macos-arm64) asset=oxrift-macos-arm64 ;;
        *) fail "unexpected host platform $platform" ;;
    esac
    archive="$out/packages/oxrift-xboard-${version}-${platform}.tar.gz"
    [[ -s $archive ]] || fail "package-release did not produce archive $archive"
    unpacked="$work/unpacked-$version"
    rm -rf "$unpacked"
    mkdir -p "$unpacked"
    tar -xzf "$archive" -C "$unpacked"
    [[ -x "$unpacked/oxrift-$platform" ]] || fail "tar.gz missing oxrift-$platform"
    [[ "$("$unpacked/oxrift-$platform" --version)" == "oxrift $version" ]] || fail "tar.gz binary version mismatch"
    for required in install.sh README.md LICENSE docs/xboard-node.md RELEASE; do
        [[ -s "$unpacked/$required" ]] || fail "tar.gz missing $required"
    done
    grep -Fq "version=$version" "$unpacked/RELEASE" || fail 'tar.gz RELEASE version mismatch'
    local dir="$release/releases/download/v$version"
    mkdir -p "$dir"
    cp -R "$out"/. "$dir"/
    (cd "$dir" && sha256sum -c SHA256SUMS >/dev/null) || fail 'release directory SHA256SUMS verification failed'
    printf '%s\n' "$dir"
}

log "work directory: $work"
v1=0.0.7-xb.1
v2=0.0.7-xb.2
package_release "$v1" >/dev/null
package_release "$v2" >/dev/null
installer_v1="$work/unpacked-$v1/install.sh"
installer_v2="$work/unpacked-$v2/install.sh"
[[ -x $installer_v1 && -x $installer_v2 ]] || fail 'extracted tar.gz installers missing'

common=(OXRIFT_ROOT="$root" OXRIFT_REPOSITORY="file://$release")
secret='drill-hidden-token-value'

# 1. Reject non-custom upstream version to prevent overwriting custom installs.
log "checking non-custom version rejection"
if env "${common[@]}" OXRIFT_ALLOW_UPSTREAM=0 \
    bash "$installer_v1" v0.0.7 --interface xbnode --api-host https://panel.example.com \
    --node-id 12,13 --name xboard_local --api-key "$secret" >"$work/reject.log" 2>&1; then
    fail 'non-custom version was not rejected'
fi
grep -q '拒绝安装非定制版本' "$work/reject.log" || fail 'missing non-custom rejection message'
log "non-custom version rejected as expected"

# 2. First install with hidden interactive key input via pty.
log "installing v$v1 with hidden key input (pty)"
set +e
env "${common[@]}" DRILL_INPUT="$secret" \
    python3 scripts/drills/pty_hidden_input.py bash "$installer_v1" "v$v1" \
    --interface xbnode --api-host https://panel.example.com --node-id 12,13 --name xboard_local \
    >"$work/pty-install.log" 2>&1
pty_status=$?
set -e
[[ $pty_status -eq 0 ]] || { cat "$work/pty-install.log" >&2; fail "pty install failed with $pty_status"; }
if grep -Fq "$secret" "$work/pty-install.log"; then
    fail 'hidden key input echoed the secret to the terminal output'
fi
log "hidden key input did not echo the secret"

config="$root/etc/oxrift/oxrift.yaml"
binary="$root/usr/local/bin/oxrift"
manager="$root/usr/local/bin/oxriftctl"
[[ "$($binary --version)" == "oxrift $v1" ]] || fail 'installed binary version mismatch'
grep -Fx '    interface: xbnode' "$config" >/dev/null || fail 'missing xbnode interface in config'
grep -Fx '    mode: node' "$config" >/dev/null || fail 'missing mode: node in config'
grep -Fx '    node_ids: [12, 13]' "$config" >/dev/null || fail 'missing node_ids in config'
grep -Fq "$secret" "$config" || fail 'token missing from config'
"$binary" check --config "$config" >/dev/null || fail 'installed config check failed'
log "first install verified (config retains node mode settings)"

# 2b. Traffic residue detection and warnings (M1/M2): never delete or replay.
traffic_dir="$root/etc/oxrift/.oxrift-cache/traffic/drill-node"
mkdir -p "$traffic_dir"
ready_file="$traffic_dir/1000-drill.ready.json"
unconfirmed_file="$traffic_dir/1001-drill.unconfirmed.json"
printf '{"7":[100,200]}\n' > "$ready_file"
printf '{"7":[300,400]}\n' > "$unconfirmed_file"
env "${common[@]}" "$manager" traffic-status >"$work/traffic-status.log" 2>&1 \
    || fail 'traffic-status failed'
grep -q '流量批次提醒' "$work/traffic-status.log" || fail 'traffic-status missing warning'
grep -q '1001-drill.unconfirmed.json' "$work/traffic-status.log" || fail 'traffic-status missing unconfirmed path'
grep -q '1000-drill.ready.json' "$work/traffic-status.log" || fail 'traffic-status missing ready path'
grep -q '人工' "$work/traffic-status.log" || fail 'traffic-status missing manual reconciliation hint'
env "${common[@]}" "$manager" status >"$work/status-warning.log" 2>&1 || fail 'status failed'
grep -q '1001-drill.unconfirmed.json' "$work/status-warning.log" || fail 'status missing traffic residue warning'
env "${common[@]}" "$manager" check >"$work/check-warning.log" 2>&1 || fail 'check failed'
grep -q '1001-drill.unconfirmed.json' "$work/check-warning.log" || fail 'check missing traffic residue warning'
[[ -f $ready_file && -f $unconfirmed_file ]] || fail 'traffic-status/status/check deleted residue files'
log "traffic residue detection verified without deleting files"

# 2c. Failed upgrade restart must auto-rollback binary and config.
log "testing failed restart auto-rollback (OXRIFT_DRILL_FAIL_RESTART=1)"
set +e
env "${common[@]}" OXRIFT_API_KEY="$secret" OXRIFT_DRILL_FAIL_RESTART=1 \
    bash "$installer_v2" "v$v2" --interface xbnode --api-host https://panel.example.com \
    --node-id 15 --name failtest >"$work/fail-restart.log" 2>&1
restart_status=$?
set -e
[[ $restart_status -ne 0 ]] || { cat "$work/fail-restart.log" >&2; fail 'failed-restart upgrade unexpectedly succeeded'; }
grep -q '已自动恢复备份' "$work/fail-restart.log" || fail 'missing auto-rollback confirmation'
grep -q 'pre-install' "$work/fail-restart.log" || fail 'auto-rollback did not report backup path'
[[ "$("$binary" --version)" == "oxrift $v1" ]] || fail 'failed upgrade did not restore v1 binary'
grep -Fx '    node_ids: [12, 13]' "$config" >/dev/null || fail 'failed upgrade lost original config'
if grep -Fq 'failtest:' "$config"; then fail 'failed upgrade did not restore config snapshot'; fi
log "failed restart auto-rollback verified"

# 3. Upgrade to v2 while adding another panel binding.
log "upgrading to v$v2 with an added binding"
upgrade_log="$work/upgrade.log"
env "${common[@]}" OXRIFT_API_KEY="$secret" bash "$installer_v2" "v$v2" \
    --interface xbnode --api-host https://panel.example.com --node-id 14 --name extra \
    >"$upgrade_log" 2>&1 || { cat "$upgrade_log" >&2; fail 'upgrade failed'; }
[[ "$($binary --version)" == "oxrift $v2" ]] || fail 'upgrade binary version mismatch'
grep -Fx '    node_ids: [12, 13]' "$config" >/dev/null || fail 'upgrade lost original binding'
grep -Fq '"extra":' "$config" || fail 'upgrade did not add extra binding'
backup_path=$(grep -oE "$root/etc/oxrift/backups/[^ ]+" "$upgrade_log" | tail -n 1)
[[ -n $backup_path && -d $backup_path ]] || fail 'upgrade did not create a pre-install backup'
[[ -f $backup_path/oxrift.yaml && -f $backup_path/oxrift ]] || fail 'backup is missing config or binary'
[[ "$("$backup_path/oxrift" --version)" == "oxrift $v1" ]] || fail 'backup binary is not the previous version'
log "upgrade verified, backup at $backup_path"

# 4. Manager commands: hidden local disable/enable, backup, unbind.
log "testing manager disable-node/enable-node/backup/unbind"
env "${common[@]}" "$manager" disable-node xboard_local 13 >"$work/disable.log" 2>&1 \
    || { cat "$work/disable.log" >&2; fail 'disable-node failed'; }
grep -Fq 'disabled_node_ids:' "$config" && grep -Fq -- '- 13' "$config" || fail 'disable-node did not update config'
env "${common[@]}" "$manager" enable-node xboard_local 13 >"$work/enable.log" 2>&1 \
    || { cat "$work/enable.log" >&2; fail 'enable-node failed'; }
if grep -Fq 'disabled_node_ids' "$config"; then fail 'enable-node did not clear disabled ids'; fi
cmp_before=$(sha256sum "$config" | awk '{print $1}')
env "${common[@]}" "$manager" backup >"$work/manual-backup.log" 2>&1 \
    || { cat "$work/manual-backup.log" >&2; fail 'manual backup failed'; }
grep -q '1001-drill.unconfirmed.json' "$work/manual-backup.log" || fail 'backup missing traffic residue warning'
manual_backup=$(grep -oE "$root/etc/oxrift/backups/[^ ]+" "$work/manual-backup.log" | tail -n 1)
[[ -d $manual_backup ]] || fail 'manual backup directory missing'
[[ "$(sha256sum "$config" | awk '{print $1}')" == "$cmp_before" ]] || fail 'backup modified live config'
env "${common[@]}" "$manager" unbind extra >"$work/unbind.log" 2>&1 \
    || { cat "$work/unbind.log" >&2; fail 'unbind failed'; }
grep -q '1001-drill.unconfirmed.json' "$work/unbind.log" || fail 'unbind missing traffic residue warning'
[[ -f $ready_file && -f $unconfirmed_file ]] || fail 'unbind deleted traffic residue files'
if grep -Fq 'extra:' "$config"; then fail 'unbind did not remove extra binding'; fi
log "manager commands verified"

# 5. Rollback restores previous version and configuration.
log "rolling back to pre-upgrade backup"
env "${common[@]}" "$manager" rollback "$(basename "$backup_path")" >"$work/rollback.log" 2>&1 \
    || { cat "$work/rollback.log" >&2; fail 'rollback failed'; }
[[ "$($binary --version)" == "oxrift $v1" ]] || fail 'rollback did not restore previous binary version'
grep -Fx '    node_ids: [12, 13]' "$config" >/dev/null || fail 'rollback lost original config'
grep -Fq "$secret" "$config" || fail 'rollback lost token config'
if grep -Fq 'extra:' "$config"; then fail 'rollback did not restore config snapshot'; fi
"$binary" check --config "$config" >/dev/null || fail 'rollback config check failed'
log "rollback verified (v$v1 restored, config preserved/restored)"

# 5b. Rollback pre-validation must reject a bad backup before overwriting files.
log "testing rollback pre-validation rejects corrupt backup"
live_config_hash=$(sha256sum "$config" | awk '{print $1}')
live_version=$("$binary" --version)
bad_backup="$root/etc/oxrift/backups/bad-rollback-config"
mkdir -p "$bad_backup"
sed 's/schema_version: 2/schema_version: 999/' "$config" > "$bad_backup/oxrift.yaml"
cp -p "$binary" "$bad_backup/oxrift"
if env "${common[@]}" "$manager" rollback bad-rollback-config >"$work/bad-rollback.log" 2>&1; then
    fail 'corrupt backup rollback unexpectedly succeeded'
fi
grep -q '回滚预校验失败' "$work/bad-rollback.log" || fail 'missing rollback pre-validation error'
[[ "$(sha256sum "$config" | awk '{print $1}')" == "$live_config_hash" ]] || fail 'corrupt rollback modified live config'
[[ "$("$binary" --version)" == "$live_version" ]] || fail 'corrupt rollback replaced live binary'
log "rollback pre-validation rejected corrupt backup without overwriting live files"

# 6. Manager update action upgrades to the next custom version.
log "testing manager update to v$v2"
env "${common[@]}" "$manager" update "v$v2" >"$work/update.log" 2>&1 \
    || { cat "$work/update.log" >&2; fail 'manager update failed'; }
[[ "$($binary --version)" == "oxrift $v2" ]] || fail 'manager update did not install v2'
grep -Fx '    node_ids: [12, 13]' "$config" >/dev/null || fail 'manager update lost node config'
grep -Fq "$secret" "$config" || fail 'manager update lost token config'
log "manager update verified"
[[ -f $ready_file && -f $unconfirmed_file ]] || fail 'traffic residue files were removed during drill'

log "install/upgrade/backup/rollback drill PASSED"
