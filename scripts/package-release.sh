#!/usr/bin/env bash
# Package already-built release assets into versioned -xb.N artifacts.
# Gate: refuses to package if any requested platform asset is missing,
# empty, checksum-mismatched, or version-mismatched. Never publishes.
set -euo pipefail

fail() { printf 'release package failed: %s\n' "$*" >&2; exit 1; }

version=
input_dir=dist
out_dir=dist
require_linux=0
platforms=()
while (($#)); do
    case $1 in
        --version) version=${2:-}; shift 2 ;;
        --input-dir) input_dir=${2:-}; shift 2 ;;
        --out-dir) out_dir=${2:-}; shift 2 ;;
        --require-linux) require_linux=1; shift ;;
        --platform)
            case ${2:-} in
                linux-amd64) platforms+=(linux-amd64) ;;
                linux-arm64) platforms+=(linux-arm64) ;;
                macos-amd64) platforms+=(macos-amd64) ;;
                macos-arm64) platforms+=(macos-arm64) ;;
                *) fail "unknown platform ${2:-}" ;;
            esac
            shift 2 ;;
        -h|--help)
            echo 'package-release.sh --version 0.0.7-xb.1 [--input-dir dist] [--out-dir dist] [--require-linux] [--platform linux-amd64 ...]'
            exit 0 ;;
        *) fail "unknown option $1" ;;
    esac
done
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+-xb\.[0-9]+$ ]] || fail "package version must look like X.Y.Z-xb.N, got '$version'"
if (( ${#platforms[@]} == 0 )); then
    if ((require_linux)) || [[ -f $input_dir/oxrift-linux-amd64 || -f $input_dir/oxrift-linux-arm64 ]]; then
        platforms+=(linux-amd64)
        [[ $require_linux -eq 1 || -f $input_dir/oxrift-linux-arm64 ]] && platforms+=(linux-arm64)
    fi
    [[ -f $input_dir/oxrift-macos-arm64 ]] && platforms+=(macos-arm64)
    [[ -f $input_dir/oxrift-macos-amd64 ]] && platforms+=(macos-amd64)
fi
if (( require_linux )); then
    for platform in linux-amd64 linux-arm64; do
        found=0
        for existing in "${platforms[@]}"; do
            [[ $existing == "$platform" ]] && found=1
        done
        (( found )) || platforms+=("$platform")
    done
fi
(( ${#platforms[@]} > 0 )) || fail 'no platform assets found to package'
root=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$out_dir" "$out_dir/packages"
declare -a packaged=()
for platform in "${platforms[@]}"; do
    case $platform in
        linux-amd64) asset=oxrift-linux-amd64 ;;
        linux-arm64) asset=oxrift-linux-arm64 ;;
        macos-amd64) asset=oxrift-macos-amd64 ;;
        macos-arm64) asset=oxrift-macos-arm64 ;;
    esac
    [[ -s $input_dir/$asset ]] || fail "missing platform asset $input_dir/$asset; refusing to package"
    if [[ -f $input_dir/$asset.sha256 ]]; then
        expected_sha=$(awk '{print $1}' "$input_dir/$asset.sha256")
        actual_sha=$(sha256sum "$input_dir/$asset" | awk '{print $1}')
        [[ $expected_sha == "$actual_sha" ]] || fail "checksum mismatch for $asset"
    fi
    if [[ -f $input_dir/$asset.version ]]; then
        file_version=$(tr -d '\r\n' < "$input_dir/$asset.version")
        [[ $file_version == "$version" ]] || fail "asset version $file_version does not match requested $version"
    elif [[ -f $input_dir/VERSION ]]; then
        file_version=$(tr -d '\r\n' < "$input_dir/VERSION")
        [[ $file_version == "$version" ]] || fail "asset VERSION $file_version does not match requested $version"
    fi
    if [[ -f $input_dir/$asset.platform ]]; then
        file_platform=$(tr -d '\r\n' < "$input_dir/$asset.platform")
        [[ $file_platform == "$platform" ]] || fail "asset platform $file_platform does not match $platform"
    elif [[ -f $input_dir/PLATFORM ]]; then
        file_platform=$(tr -d '\r\n' < "$input_dir/PLATFORM")
        [[ $file_platform == "$platform" ]] || fail "asset PLATFORM $file_platform does not match $platform"
    fi
    stage=$(mktemp -d)
    install -m 0755 "$input_dir/$asset" "$stage/$asset"
    install -m 0755 "$root/scripts/install.sh" "$stage/install.sh"
    cp "$root/README.md" "$stage/README.md"
    cp "$root/LICENSE" "$stage/LICENSE"
    mkdir -p "$stage/docs"
    cp "$root/docs/xboard-node.md" "$stage/docs/xboard-node.md"
    printf 'version=%s\nplatform=%s\nasset=%s\n' "$version" "$platform" "$asset" > "$stage/RELEASE"
    if [[ ! "$out_dir/$asset" -ef "$input_dir/$asset" ]]; then
        cp "$input_dir/$asset" "$out_dir/$asset"
    fi
    archive_rel="packages/oxrift-xboard-${version}-${platform}.tar.gz"
    archive="$out_dir/$archive_rel"
    tar -czf "$archive" -C "$stage" .
    rm -rf -- "$stage"
    {
        printf '%s\n' "$version" > "$out_dir/VERSION"
        (cd "$out_dir" && sha256sum "$asset" "$archive_rel")
    } > "$out_dir/SHA256SUMS.$platform"
    packaged+=("$archive")
done
cp "$root/scripts/install.sh" "$out_dir/install.sh"
: > "$out_dir/SHA256SUMS"
for platform in "${platforms[@]}"; do
    case $platform in
        linux-amd64) asset=oxrift-linux-amd64 ;;
        linux-arm64) asset=oxrift-linux-arm64 ;;
        macos-amd64) asset=oxrift-macos-amd64 ;;
        macos-arm64) asset=oxrift-macos-arm64 ;;
    esac
    archive_rel="packages/oxrift-xboard-${version}-${platform}.tar.gz"
    [[ -s $out_dir/$asset ]] || fail "missing packaged asset $out_dir/$asset"
    [[ -s $out_dir/$archive_rel ]] || fail "missing packaged archive $out_dir/$archive_rel"
    (cd "$out_dir" && sha256sum "$asset" "$archive_rel") >> "$out_dir/SHA256SUMS"
done
(cd "$out_dir" && sha256sum install.sh) >> "$out_dir/SHA256SUMS"
{
    printf '{"version":"%s","tag":"v%s","assets":[' "$version" "$version"
    first=1
    for platform in "${platforms[@]}"; do
        case $platform in
            linux-amd64) asset=oxrift-linux-amd64 ;;
            linux-arm64) asset=oxrift-linux-arm64 ;;
            macos-amd64) asset=oxrift-macos-amd64 ;;
            macos-arm64) asset=oxrift-macos-arm64 ;;
        esac
        if (( first )); then first=0; else printf ','; fi
        printf '{"platform":"%s","asset":"%s","package":"oxrift-xboard-%s-%s.tar.gz"}' "$platform" "$asset" "$version" "$platform"
    done
    printf ']}\n'
} > "$out_dir/release-manifest.json"
printf 'packaged version %s: %s\n' "$version" "${packaged[*]}"
