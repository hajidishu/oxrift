#!/usr/bin/env bash
# Build one Oxrift custom release binary and place it in the output directory.
# Never pushes, publishes, tags, or deploys anything.
set -euo pipefail

fail() { printf 'release build failed: %s\n' "$*" >&2; exit 1; }

version=
target=
profile=release
out_dir=dist
while (($#)); do
    case $1 in
        --version) version=${2:-}; shift 2 ;;
        --target) target=${2:-}; shift 2 ;;
        --profile) profile=${2:-}; shift 2 ;;
        --out-dir) out_dir=${2:-}; shift 2 ;;
        -h|--help)
            echo 'build-release.sh --version 0.0.7-xb.1 [--target TRIPLE] [--profile release|dev] [--out-dir dist]'
            exit 0 ;;
        *) fail "unknown option $1" ;;
    esac
done
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+-xb\.[0-9]+$ ]] || fail "custom version must look like X.Y.Z-xb.N, got '$version'"
target=${target:-${OXRIFT_BUILD_TARGET:-}}
host=$(rustc -vV | awk '/^host:/{print $2}')
if [[ -z $target ]]; then target=$host; fi
case $profile in
    release) profile_flag=() ; profile_dir=release ;;
    dev|debug) profile_flag=() ; profile_dir=debug ;;
    *) fail "unsupported profile $profile" ;;
esac
export OXRIFT_CUSTOM_VERSION=$version
target_root=${CARGO_TARGET_DIR:-target}
if [[ $target == "$host" ]]; then
    if [[ $profile == release ]]; then
        cargo build --locked --release --package oxrift
    else
        cargo build --locked --package oxrift
    fi
    binary="$target_root/$profile_dir/oxrift"
else
    if [[ $profile == release ]]; then
        cargo build --locked --release --package oxrift --target "$target"
    else
        cargo build --locked --package oxrift --target "$target"
    fi
    binary="$target_root/$target/$profile_dir/oxrift"
fi
[[ -x $binary ]] || fail "missing built binary $binary"
reported=$("$binary" --version)
[[ $reported == "oxrift $version" ]] || fail "binary reports '$reported', expected 'oxrift $version'"
case $target in
    x86_64-unknown-linux-gnu) asset=oxrift-linux-amd64; platform=linux-amd64 ;;
    aarch64-unknown-linux-gnu) asset=oxrift-linux-arm64; platform=linux-arm64 ;;
    x86_64-apple-darwin) asset=oxrift-macos-amd64; platform=macos-amd64 ;;
    aarch64-apple-darwin) asset=oxrift-macos-arm64; platform=macos-arm64 ;;
    *) asset="oxrift-$target"; platform=$target ;;
esac
mkdir -p "$out_dir"
install -m 0755 "$binary" "$out_dir/$asset"
printf '%s\n' "$version" > "$out_dir/VERSION"
printf '%s\n' "$platform" > "$out_dir/PLATFORM"
printf '%s\n' "$version" > "$out_dir/$asset.version"
printf '%s\n' "$platform" > "$out_dir/$asset.platform"
(
    cd "$out_dir"
    sha256sum "$asset" > "$asset.sha256"
)
printf 'built %s (%s) for %s\n' "$asset" "$profile" "$version"
