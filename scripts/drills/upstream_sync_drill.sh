#!/usr/bin/env bash
# Isolated git drill for scripts/sync-upstream.sh:
#   - success: non-conflicting fake upstream v0.0.8 + tests + build + package
#   - conflict: conflicting fake upstream v0.0.8 -> exit 10, no package
#   - test failure: failing test command -> exit 20, no package
#   - build failure: failing build profile -> exit 21, no package
# Uses only local temporary git repositories; never touches remotes or pushes.
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
cd "$repo"
log() { printf '[sync-drill] %s\n' "$*"; }
fail() { printf '[sync-drill] FAILED: %s\n' "$*" >&2; exit 1; }

work=$(mktemp -d "${TMPDIR:-/tmp}/oxrift-sync-drill-XXXXXX")
cleanup() { rm -rf -- "$work"; }
trap cleanup EXIT
log "work directory: $work"

export GIT_AUTHOR_NAME='drill bot'
export GIT_AUTHOR_EMAIL='drill@example.invalid'
export GIT_COMMITTER_NAME='drill bot'
export GIT_COMMITTER_EMAIL='drill@example.invalid'
# Reuse the repository target directory for faster local crate rebuilds.
export CARGO_TARGET_DIR="$repo/target"

make_upstream() {
    local dir=$1 mode=$2
    git clone --quiet --no-hardlinks --branch main "$repo" "$dir"
    git -C "$dir" checkout --quiet main
    if [[ $mode == conflict ]]; then
        python3 - "$dir" <<'PY'
import sys
from pathlib import Path
root = Path(sys.argv[1])
p = root / "crates/proxy-config/src/schema.rs"
s = p.read_text()
old = '''#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum XboardMode {
    Machine(XboardBinding),
}
'''
new = '''#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum XboardMode {
    Machine(XboardBinding),
    Legacy(XboardBinding),
}
'''
assert old in s, "expected XboardMode block in main schema.rs"
p.write_text(s.replace(old, new, 1))
PY
    else
        python3 - "$dir" <<'PY'
import re
import sys
from pathlib import Path
root = Path(sys.argv[1])
toml = root / "Cargo.toml"
text = toml.read_text()
old = '[workspace.package]\nversion = "0.0.7"'
assert old in text, "expected workspace version 0.0.7"
toml.write_text(text.replace(old, '[workspace.package]\nversion = "0.0.8"', 1))
lock = root / "Cargo.lock"
lines = lock.read_text().splitlines(keepends=True)
members = {"oxrift", "proxy-ffi", "proxy-config", "proxy-core", "panel-adapters"}
out = []
current = None
for line in lines:
    m = re.match(r'^name = "([^"]+)"', line)
    if m:
        current = m.group(1)
    elif current in members and line == 'version = "0.0.7"\n':
        line = 'version = "0.0.8"\n'
    out.append(line)
lock.write_text("".join(out))
todo = root / "docs/TODO.md"
with todo.open("a") as handle:
    handle.write("\n- fake upstream v0.0.8 drill change\n")
PY
    fi
    git -C "$dir" add -A
    git -C "$dir" commit --quiet -m "Release Oxrift v0.0.8 ($mode)"
    git -C "$dir" tag "v0.0.8"
}

log "creating fake upstream repositories"
make_upstream "$work/upstream-ok" ok
make_upstream "$work/upstream-conflict" conflict

clone_custom() {
    local dir=$1
    git clone --quiet --no-hardlinks --branch custom/xboard-node "$repo" "$dir"
    git -C "$dir" config user.name 'drill bot'
    git -C "$dir" config user.email 'drill@example.invalid'
}

# 1. Success: merge upstream, tests, host build, package versioned -xb.1.
log "success scenario: non-conflicting upstream v0.0.8"
clone_custom "$work/success"
(
    cd "$work/success"
    OXRIFT_BUILD_PROFILE=dev \
        bash scripts/sync-upstream.sh --upstream-repo "$work/upstream-ok" --out-dir dist \
        --version-out version.env >"$work/success.log" 2>&1
) || { cat "$work/success.log" >&2; fail 'success sync drill failed'; }
grep -q 'custom version: 0.0.8-xb.1' "$work/success.log" || fail 'missing custom version log'
[[ -f "$work/success/dist/release-manifest.json" ]] || fail 'missing release manifest'
grep -q '"version":"0.0.8-xb.1"' "$work/success/dist/release-manifest.json" || fail 'manifest version mismatch'
[[ -s "$work/success/version.env" ]] || fail 'missing version.env'
grep -Eq '^BASE_COMMIT=[0-9a-f]{40}$' "$work/success/version.env" || fail 'version.env missing BASE_COMMIT'
grep -Eq '^UPSTREAM_COMMIT=[0-9a-f]{40}$' "$work/success/version.env" || fail 'version.env missing UPSTREAM_COMMIT'
base_commit=$(sed -n 's/^BASE_COMMIT=//p' "$work/success/version.env")
upstream_commit=$(sed -n 's/^UPSTREAM_COMMIT=//p' "$work/success/version.env")
[[ "$(git -C "$work/success" rev-parse "v0.0.8^{commit}")" == "$upstream_commit" ]] || fail 'UPSTREAM_COMMIT mismatch'
[[ "$(git -C "$work/success" rev-parse 'HEAD^1')" == "$base_commit" ]] || fail 'BASE_COMMIT mismatch with merge first parent'
[[ "$(tr -d '\r\n' < "$work/success/dist/VERSION")" == '0.0.8-xb.1' ]] || fail 'VERSION mismatch'
grep -q '^version = "0.0.8"' "$work/success/Cargo.toml" || fail 'merged Cargo.toml not at 0.0.8'
grep -q 'fake upstream v0.0.8 drill change' "$work/success/docs/TODO.md" || fail 'upstream commit was not merged'
[[ -f "$work/success/apps/proxy/src/runtime/managed/xbnode/node.rs" ]] || fail 'custom node runtime missing after merge'
grep -q 'XboardNodeBinding' "$work/success/crates/proxy-config/src/schema.rs" || fail 'custom schema missing after merge'
grep -q 'is_custom_version' "$work/success/scripts/install.sh" || fail 'custom installer missing after merge'
[[ -f "$work/success/docs/xboard-node.md" ]] || fail 'custom docs missing after merge'
package_count=$(ls "$work/success/dist/packages"/oxrift-xboard-0.0.8-xb.1-*.tar.gz 2>/dev/null | wc -l | tr -d ' ')
[[ $package_count -ge 1 ]] || fail 'no versioned -xb.1 package was created'
[[ -s "$work/success/dist/SHA256SUMS" ]] || fail 'missing aggregate dist/SHA256SUMS'
grep -q 'oxrift-xboard-0.0.8-xb.1-' "$work/success/dist/SHA256SUMS" || fail 'aggregate SHA256SUMS does not cover the release archive'
grep -q 'install.sh' "$work/success/dist/SHA256SUMS" || fail 'aggregate SHA256SUMS does not cover install.sh'
(cd "$work/success/dist" && sha256sum -c SHA256SUMS >/dev/null) || fail 'dist/SHA256SUMS verification failed'
head_commit=$(git -C "$work/success" log -1 --pretty=%s)
[[ $head_commit == "chore: merge upstream stable v0.0.8" ]] || fail "unexpected merge commit: $head_commit"
log "success scenario PASSED (package count=$package_count, SHA256SUMS verified)"

# 2. Conflict: merge conflict must abort, exit 10, list file, no package.
log "conflict scenario: overlapping upstream schema change"
clone_custom "$work/conflict"
set +e
(
    cd "$work/conflict"
    OXRIFT_BUILD_PROFILE=dev \
        bash scripts/sync-upstream.sh --upstream-repo "$work/upstream-conflict" --out-dir dist \
        >"$work/conflict.log" 2>&1
)
conflict_status=$?
set -e
[[ $conflict_status -eq 10 ]] || { cat "$work/conflict.log" >&2; fail "expected conflict exit 10, got $conflict_status"; }
grep -q '上游同步冲突' "$work/conflict.log" || fail 'missing conflict error message'
grep -q 'crates/proxy-config/src/schema.rs' "$work/conflict.log" || fail 'conflict file not listed'
[[ ! -e "$work/conflict/dist/packages" ]] || fail 'conflict scenario generated a package'
if git -C "$work/conflict" status --porcelain | grep -q .; then fail 'conflict left dirty working tree'; fi
log "conflict scenario PASSED (exit 10, no package, clean tree)"

# 3. Test failure: block packaging with exit 20.
log "test-failure scenario"
clone_custom "$work/test-fail"
set +e
(
    cd "$work/test-fail"
    OXRIFT_SYNC_TEST_CMD=false OXRIFT_BUILD_PROFILE=dev \
        bash scripts/sync-upstream.sh --upstream-repo "$work/upstream-ok" --out-dir dist \
        >"$work/test-fail.log" 2>&1
)
test_status=$?
set -e
[[ $test_status -eq 20 ]] || { cat "$work/test-fail.log" >&2; fail "expected test failure exit 20, got $test_status"; }
grep -q '回归测试失败' "$work/test-fail.log" || fail 'missing test failure message'
grep -q 'git reset --hard HEAD~1' "$work/test-fail.log" || fail 'missing merge rollback hint after test failure'
[[ ! -e "$work/test-fail/dist/packages" ]] || fail 'test failure generated a package'
log "test-failure scenario PASSED (exit 20, no package)"

# 4. Build failure: block packaging with exit 21.
log "build-failure scenario"
clone_custom "$work/build-fail"
set +e
(
    cd "$work/build-fail"
    OXRIFT_SYNC_TEST_CMD=true OXRIFT_BUILD_PROFILE=invalid \
        bash scripts/sync-upstream.sh --upstream-repo "$work/upstream-ok" --out-dir dist \
        >"$work/build-fail.log" 2>&1
)
build_status=$?
set -e
[[ $build_status -eq 21 ]] || { cat "$work/build-fail.log" >&2; fail "expected build failure exit 21, got $build_status"; }
grep -q '构建失败' "$work/build-fail.log" || fail 'missing build failure message'
grep -q 'git reset --hard HEAD~1' "$work/build-fail.log" || fail 'missing merge rollback hint after build failure'
[[ ! -e "$work/build-fail/dist/packages" ]] || fail 'build failure generated a package'
log "build-failure scenario PASSED (exit 21, no package)"

# 5. Remote selection: when origin=fork (no v0.0.8, has decoy tag) and upstream=official (v0.0.8),
# sync-upstream.sh with no explicit --upstream-repo/--upstream-url must pull from upstream, never origin.
log "remote-selection scenario: origin=fork vs upstream=official"
git clone --quiet --no-hardlinks --branch custom/xboard-node "$repo" "$work/fake-origin"
git -C "$work/fake-origin" tag "v9.9.9-xb.1"
clone_custom "$work/remote-select"
git -C "$work/remote-select" remote set-url origin "$work/fake-origin"
git -C "$work/remote-select" remote add upstream "$work/upstream-ok"
(
    cd "$work/remote-select"
    bash scripts/sync-upstream.sh --merge-only --version-out version.env >"$work/remote-select.log" 2>&1
) || { cat "$work/remote-select.log" >&2; fail 'remote-selection sync drill failed'; }
grep -q 'from remote upstream' "$work/remote-select.log" || { cat "$work/remote-select.log" >&2; fail 'sync did not select git remote upstream'; }
[[ "$(sed -n 's/^UPSTREAM_TAG=//p' "$work/remote-select/version.env")" == 'v0.0.8' ]] || fail 'remote-selection did not resolve v0.0.8 from upstream'
[[ "$(sed -n 's/^UPSTREAM_COMMIT=//p' "$work/remote-select/version.env")" == "$(git -C "$work/upstream-ok" rev-parse 'v0.0.8^{commit}')" ]] || fail 'remote-selection UPSTREAM_COMMIT mismatch'
log "remote-selection scenario PASSED (selected upstream over origin)"

log "upstream sync success/conflict/error-gate drill PASSED"
