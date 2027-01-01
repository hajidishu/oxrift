#!/usr/bin/env bash
# Detect the latest official stable Oxrift tag, merge it into the current
# custom branch while preserving custom commits, run regression tests and a
# build, and only then package a versioned -xb.N artifact.
# Never pushes, creates a remote, tags a release, or publishes/deploys.
set -euo pipefail

fail() { printf 'sync-upstream failed: %s\n' "$*" >&2; exit 1; }
log() { printf '[sync-upstream] %s\n' "$*" >&2; }

repo_root=$(git rev-parse --show-toplevel 2>/dev/null) || fail 'not inside a git repository'
cd "$repo_root"

upstream_repo=${OXRIFT_UPSTREAM_REPO:-}
upstream_remote=${OXRIFT_UPSTREAM_REMOTE:-}
upstream_remote_explicit=0
if [[ -n $upstream_remote ]]; then
    upstream_remote_explicit=1
fi
upstream_url=${OXRIFT_UPSTREAM_URL:-}
default_upstream_url='https://github.com/hajidishu/oxrift'
upstream_ref=${OXRIFT_UPSTREAM_REF:-}
revision=
merge_only=0
version_out=
out_dir=${OXRIFT_RELEASE_DIST:-dist}
build_profile=${OXRIFT_BUILD_PROFILE:-release}
tests_cmd=${OXRIFT_SYNC_TEST_CMD:-"cargo test --locked --workspace"}

while (($#)); do
    case $1 in
        --upstream-repo) upstream_repo=${2:-}; shift 2 ;;
        --upstream-remote) upstream_remote=${2:-}; upstream_remote_explicit=1; shift 2 ;;
        --upstream-url) upstream_url=${2:-}; shift 2 ;;
        --upstream-ref) upstream_ref=${2:-}; shift 2 ;;
        --revision) revision=${2:-}; shift 2 ;;
        --merge-only) merge_only=1; shift ;;
        --version-out) version_out=${2:-}; shift 2 ;;
        --out-dir) out_dir=${2:-}; shift 2 ;;
        --profile) build_profile=${2:-}; shift 2 ;;
        -h|--help)
            echo 'sync-upstream.sh [--upstream-repo PATH|URL] [--upstream-remote NAME] [--upstream-url URL] [--upstream-ref vX.Y.Z] [--revision N] [--merge-only] [--version-out FILE] [--out-dir dist] [--profile release|dev]'
            echo 'Default upstream source: git remote "upstream" when configured (never "origin"), else https://github.com/hajidishu/oxrift.'
            echo 'env: OXRIFT_UPSTREAM_REMOTE, OXRIFT_UPSTREAM_URL, OXRIFT_UPSTREAM_REPO, OXRIFT_SYNC_TEST_CMD'
            exit 0 ;;
        *) fail "unknown option $1" ;;
    esac
done

version_gt() {
    local a=$1 b=$2
    local IFS=.
    local -a left=($a) right=($b)
    local i
    for i in 0 1 2; do
        (( 10#${left[i]:-0} > 10#${right[i]:-0} )) && return 0
        (( 10#${left[i]:-0} < 10#${right[i]:-0} )) && return 1
    done
    return 1
}

latest_stable_local() {
    local repo=$1 tag best=
    while IFS= read -r tag; do
        [[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
        if [[ -z $best ]] || version_gt "${tag#v}" "${best#v}"; then best=$tag; fi
    done < <(git -C "$repo" tag --list 'v*')
    printf '%s' "$best"
}

latest_stable_remote() {
    local url=$1 sha ref tag best=
    while read -r sha ref; do
        [[ $ref == refs/tags/* ]] || continue
        tag=${ref#refs/tags/}
        [[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
        if [[ -z $best ]] || version_gt "${tag#v}" "${best#v}"; then best=$tag; fi
    done < <(git ls-remote --tags --refs "$url" 'v*')
    printf '%s' "$best"
}

# Resolve the official upstream source:
# 1. Explicit --upstream-repo / OXRIFT_UPSTREAM_REPO (local path or URL)
# 2. Explicit --upstream-url / OXRIFT_UPSTREAM_URL
# 3. Configured git remote (default "upstream", NEVER "origin")
# 4. Canonical official upstream URL https://github.com/hajidishu/oxrift
fetch_target=
source_desc=
if [[ -n $upstream_repo ]]; then
    fetch_target=$upstream_repo
    source_desc=$upstream_repo
elif [[ -n $upstream_url ]]; then
    fetch_target=$upstream_url
    source_desc=$upstream_url
else
    remote_name=${upstream_remote:-upstream}
    if remote_url=$(git remote get-url "$remote_name" 2>/dev/null); then
        fetch_target=$remote_name
        source_desc="remote $remote_name ($remote_url)"
    elif (( upstream_remote_explicit )); then
        fail "configured --upstream-remote '$remote_name' does not exist in git remotes"
    else
        fetch_target=$default_upstream_url
        source_desc=$default_upstream_url
    fi
fi

if [[ -z $upstream_ref ]]; then
    if [[ -n $upstream_repo && -d $upstream_repo ]]; then
        upstream_ref=$(latest_stable_local "$upstream_repo")
    else
        upstream_ref=$(latest_stable_remote "$fetch_target")
    fi
fi
[[ $upstream_ref =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "no official stable vX.Y.Z tag found (got '$upstream_ref')"
log "upstream stable tag: $upstream_ref (from ${source_desc:-explicit ref})"

if [[ -n $(git status --porcelain) ]]; then
    fail 'working tree is not clean; commit or discard changes before syncing upstream'
fi

# Ensure the official tag commit is available locally without creating remotes.
if ! git rev-parse -q --verify "refs/tags/$upstream_ref^{commit}" >/dev/null; then
    git fetch --no-tags "$fetch_target" "refs/tags/$upstream_ref:refs/tags/$upstream_ref" \
        || fail "cannot fetch upstream tag $upstream_ref from $source_desc"
fi
merge_target=$(git rev-parse "refs/tags/$upstream_ref^{commit}")
base_commit=$(git rev-parse HEAD)
upstream_commit=$merge_target
created_merge=0

if git merge-base --is-ancestor "$merge_target" HEAD; then
    log "HEAD already contains upstream $upstream_ref"
else
    log "merging upstream $upstream_ref into $(git rev-parse --abbrev-ref HEAD)"
    if ! git merge --no-ff --no-commit "$merge_target"; then
        conflicts=$(git diff --name-only --diff-filter=U | tr '\n' ' ')
        git merge --abort >/dev/null 2>&1 || true
        printf '上游同步冲突：合并 %s 失败，已中止合并并阻止生成定制版本与发布。\n冲突文件：%s\n请人工处理：在本地解决冲突后重新提交，并重新运行 scripts/sync-upstream.sh。\n' "$upstream_ref" "$conflicts" >&2
        exit 10
    fi
    missing=()
    [[ -f apps/proxy/src/runtime/managed/xbnode/node.rs ]] || missing+=(apps/proxy/src/runtime/managed/xbnode/node.rs)
    grep -q 'XboardNodeBinding' crates/proxy-config/src/schema.rs || missing+=(crates/proxy-config/src/schema.rs)
    grep -q 'XboardAuth::Node' crates/panel-adapters/src/xbnode.rs || missing+=(crates/panel-adapters/src/xbnode.rs)
    grep -q 'is_custom_version' scripts/install.sh || missing+=(scripts/install.sh)
    [[ -f docs/xboard-node.md ]] || missing+=(docs/xboard-node.md)
    if (( ${#missing[@]} )); then
        git merge --abort >/dev/null 2>&1 || true
        printf '上游同步校验失败：合并结果缺少定制改动标记文件：%s\n已中止合并并阻止发布，请人工检查上游是否重构了相关文件。\n' "${missing[*]}" >&2
        exit 11
    fi
    git commit -m "chore: merge upstream stable $upstream_ref" -m "Preserves Oxrift Xboard node-mode customizations."
    created_merge=1
fi

base_version=$(awk '
    /^\[workspace\.package\]/ { in_section=1; next }
    /^\[/ { in_section=0 }
    in_section && /^version[[:space:]]*=/ {
        line=$0
        sub(/^[^=]*=[[:space:]]*/, "", line)
        gsub(/["[:space:]]/, "", line)
        print line
        exit
    }
' Cargo.toml)
[[ $base_version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "cannot read numeric workspace version from Cargo.toml (got '$base_version')"

if [[ -n $revision ]]; then
    [[ $revision =~ ^[1-9][0-9]*$ ]] || fail "revision must be a positive integer (got '$revision')"
else
    max=0
    while IFS= read -r tag; do
        [[ $tag =~ ^v${base_version}-xb\.([0-9]+)$ ]] || continue
        n=${BASH_REMATCH[1]}
        (( 10#$n > max )) && max=$((10#$n))
    done < <(git tag --list "v${base_version}-xb.*")
    revision=$((max + 1))
fi
custom_version="${base_version}-xb.${revision}"
custom_tag="v${custom_version}"
log "custom version: $custom_version"

if [[ -n $version_out ]]; then
    mkdir -p "$(dirname "$version_out")"
    {
        printf 'BASE_VERSION=%s\n' "$base_version"
        printf 'CUSTOM_VERSION=%s\n' "$custom_version"
        printf 'CUSTOM_TAG=%s\n' "$custom_tag"
        printf 'UPSTREAM_TAG=%s\n' "$upstream_ref"
        printf 'BASE_COMMIT=%s\n' "$base_commit"
        printf 'UPSTREAM_COMMIT=%s\n' "$upstream_commit"
    } > "$version_out"
fi

if (( merge_only )); then
    exit 0
fi

log "running regression tests: $tests_cmd"
if ! bash -c "$tests_cmd"; then
    printf '回归测试失败：已阻止生成定制版本 %s 与发布，请修复后重试。\n' "$custom_version" >&2
    if (( created_merge )); then
        printf '本次运行已创建上游合并提交；如需回退请在仓库运行：git reset --hard HEAD~1\n' >&2
    fi
    exit 20
fi
log "building host release binary for $custom_version (profile $build_profile)"
if ! bash scripts/build-release.sh --version "$custom_version" --profile "$build_profile" --out-dir "$out_dir"; then
    printf '构建失败：已阻止生成定制版本 %s 与发布，请修复后重试。\n' "$custom_version" >&2
    if (( created_merge )); then
        printf '本次运行已创建上游合并提交；如需回退请在仓库运行：git reset --hard HEAD~1\n' >&2
    fi
    exit 21
fi
log "packaging custom release artifacts"
if ! bash scripts/package-release.sh --version "$custom_version" --input-dir "$out_dir" --out-dir "$out_dir"; then
    printf '打包失败：已阻止生成定制版本 %s 与发布，请检查构建产物。\n' "$custom_version" >&2
    exit 22
fi
log "done: custom version $custom_version packaged under $out_dir (not pushed or published)"
