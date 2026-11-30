"""Collect the notices shipped with a release binary's Rust dependencies."""

import argparse
import json
import re
import shutil
import subprocess
from pathlib import Path
from urllib.request import urlopen


NOTICE_NAME = re.compile(r"^(licen[cs]e|copying|copyright|notice|unlicense)(?:$|[-_.0-9])", re.I)
RAW_GITHUB = "https://raw.githubusercontent.com"

# These crates omit the license files from their published archive.
UPSTREAM_NOTICES = {
    ("alloc-stdlib", "0.2.4"): (
        "dropbox/rust-alloc-no-stdlib/ae42d22078b98549e987d2f03d12df7b984fde47",
        ("LICENSE",),
    ),
    ("asn1-rs-impl", "0.2.0"): (
        "rusticata/asn1-rs/a20e5f7319c896737ad0f2557037817b91ad854f",
        ("LICENSE-APACHE", "LICENSE-MIT"),
    ),
    ("yamux", "0.14.1"): (
        "libp2p/rust-yamux/cc3d0e89f615ef4f329f7a246c95a8ff1e8cc12d",
        ("LICENSE-APACHE", "LICENSE-MIT"),
    ),
}


def fetch_notices(destination, upstream, filenames):
    destination.mkdir(parents=True, exist_ok=True)
    for filename in filenames:
        with urlopen(f"{RAW_GITHUB}/{upstream}/{filename}", timeout=30) as source:
            (destination / filename).write_bytes(source.read())


def collect_package(package, destination):
    source = Path(package["manifest_path"]).parent
    notices = {
        path for path in source.rglob("*") if path.is_file() and NOTICE_NAME.match(path.name)
    }
    if package["license_file"]:
        notices.add(source / package["license_file"])

    name, version = package["name"], package["version"]
    folder = destination / f"{name}-{version}"
    if not notices:
        upstream = UPSTREAM_NOTICES.get((name, version))
        if upstream is None:
            raise ValueError(f"License text missing from {name} {version}")
        fetch_notices(folder, *upstream)
        return

    for notice in sorted(notices):
        copy = folder / notice.relative_to(source)
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(notice, copy)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust_version")
    parser.add_argument("target")
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()

    metadata = json.loads(subprocess.check_output([
        "cargo", "metadata", "--locked", "--format-version", "1",
        "--filter-platform", args.target,
    ]))
    resolved = {node["id"] for node in metadata["resolve"]["nodes"]}
    packages = sorted(metadata["packages"], key=lambda pkg: (pkg["name"], pkg["version"]))
    index = ["Package\tVersion\tDeclared license\tSource"]
    for package in packages:
        if package["source"] is None or package["id"] not in resolved:
            continue
        collect_package(package, args.destination)
        source = f"https://crates.io/crates/{package['name']}/{package['version']}"
        license_name = package["license"] or package["license_file"]
        index.append(f"{package['name']}\t{package['version']}\t{license_name}\t{source}")

    rust_upstream = f"rust-lang/rust/{args.rust_version}"
    fetch_notices(args.destination / "rust", rust_upstream, ("LICENSE-APACHE", "LICENSE-MIT", "COPYRIGHT"))
    rust_source = f"https://github.com/rust-lang/rust/tree/{args.rust_version}"
    index.append(f"Rust standard library\t{args.rust_version}\tMIT OR Apache-2.0\t{rust_source}")
    (args.destination / "index.tsv").write_text("\n".join(index) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
