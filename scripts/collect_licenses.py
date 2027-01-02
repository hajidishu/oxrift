"""Collect the Oxrift license and dependency notices for all release binaries."""

import argparse
import json
import re
import subprocess
from pathlib import Path
from urllib.request import urlopen


NOTICE_NAME = re.compile(r"^(licen[cs]e|copying|copyright|notice|unlicense)(?:$|[-_.0-9])", re.I)
RAW_GITHUB = "https://raw.githubusercontent.com"

# These crates omit the license files from their published archive.
UPSTREAM_NOTICES = {
    ("boringtun", "0.7.1"): (
        "cloudflare/boringtun/051c9d47dc9c5cb36e461b7d36dcd673820dc98b",
        ("LICENSE.md",),
    ),
    ("delegate", "0.13.5"): (
        "kobzol/rust-delegate/b129d4cbf4cc499eff7743365dcb0fe5d8d2e820",
        ("LICENSE-APACHE", "LICENSE-MIT"),
    ),
    ("jni", "0.22.4"): (
        "jni-rs/jni-rs/5ae9458a4ec44c5318f37ddc7569c1d4ae8a69e7",
        ("LICENSE-APACHE", "LICENSE-MIT"),
    ),
    ("jni-macros", "0.22.4"): (
        "jni-rs/jni-rs/33045a124105c939d1e2cbdcb5a39e5d868ffa03",
        ("LICENSE-APACHE", "LICENSE-MIT"),
    ),
    ("jni-sys-macros", "0.4.1"): (
        "jni-rs/jni-sys/64d77b7a5f119d7b55b4e2c169a4668067ff59e6",
        ("LICENSE-APACHE", "LICENSE-MIT"),
    ),
    ("rustls-platform-verifier-android", "0.2.0"): (
        "rustls/rustls-platform-verifier/252e25161a91af476cbea620e29d277592d27ec7",
        ("LICENSE-APACHE", "LICENSE-MIT"),
    ),
    ("pageant", "0.2.5"): (
        "warp-tech/russh/183a22e8f8f490fa09b6eb7bd044ef99d8c4414f",
        ("LICENSE.txt",),
    ),
    ("russh", "0.67.1"): (
        "warp-tech/russh/44cdd087752f990b02e32ed6558c39050d3bc715",
        ("LICENSE.txt",),
    ),
    ("russh-cryptovec", "0.66.2"): (
        "warp-tech/russh/783e717f416b0d57b4d85ffb64de6853fb519634",
        ("LICENSE.txt",),
    ),
    ("russh-util", "0.66.0"): (
        "warp-tech/russh/407355ec6e961934e35c0da37ba3a14cf3a40068",
        ("LICENSE.txt",),
    ),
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


def fetch_notices(upstream, filenames):
    for filename in filenames:
        with urlopen(f"{RAW_GITHUB}/{upstream}/{filename}", timeout=30) as source:
            yield filename, source.read()


def package_notices(package):
    source = Path(package["manifest_path"]).parent
    notices = {
        path for path in source.rglob("*") if path.is_file() and NOTICE_NAME.match(path.name)
    }
    if package["license_file"]:
        notices.add(source / package["license_file"])

    name, version = package["name"], package["version"]
    if not notices:
        upstream = UPSTREAM_NOTICES.get((name, version))
        if upstream is None:
            raise ValueError(f"License text missing from {name} {version}")
        yield from fetch_notices(*upstream)
        return

    for notice in sorted(notices):
        yield notice.relative_to(source).as_posix(), notice.read_bytes()


def notice_sections(content):
    text = content.replace(b"\r\n", b"\n").strip(b"\n")
    # Separate package attribution from the standard MIT grant. Keep bundled
    # notices intact unless they start with a recognizable license header.
    grant = re.search(rb"(?m)^[ \t]*Permission is hereby granted, free of charge,", text)
    if grant and text.lstrip().startswith((b"Copyright", b"MIT License", b"The MIT License")):
        yield text[:grant.start()].rstrip()
        yield text[grant.start():]
        return

    # Some Apache distributions omit the appendix or add their own exceptions.
    end = re.search(rb"(?m)^[ \t]*END OF TERMS AND CONDITIONS[ \t]*$", text)
    if end and text.lstrip().startswith(b"Apache License"):
        yield text[:end.end()]
        appendix = text[end.end():].strip(b"\n")
        if appendix.strip():
            yield appendix
        return
    yield text


class NoticeIndex:
    def __init__(self):
        self.sections = {}
        self.packages = []

    def add(self, name, version, license_name, source, notices):
        package = f"{name} {version}"
        lines = [f"{package} ({license_name})", f"  {source}"]
        for filename, content in notices:
            references = []
            for section in notice_sections(content):
                # Ignore wrapping and indentation for matching only. Emit the
                # first original text, including its formatting and punctuation.
                key = b" ".join(section.split())
                if not key:
                    raise ValueError(f"Empty notice: {package} {filename}")
                if key not in self.sections:
                    self.sections[key] = (len(self.sections) + 1, section, {})
                number, _, owners = self.sections[key]
                owners[package] = None
                references.append(f"[{number}]")
            lines.append(f"  {filename}: {' '.join(references)}")
        self.packages.append("\n".join(lines))

    def write(self, output):
        output.write(b"\nEach file lists its text sections in order. Shared sections appear once.\n\n")
        output.write("\n\n".join(self.packages).encode("utf-8"))
        output.write(b"\n\nLicense texts and notices\n")
        for number, section, owners in self.sections.values():
            output.write(f"\n{'=' * 72}\n[{number}] Used by:\n".encode("utf-8"))
            for package in owners:
                output.write(f"  {package}\n".encode("utf-8"))
            output.write(b"\n" + section + b"\n")


def release_packages(targets, repository):
    packages = {}
    for target in targets:
        metadata = json.loads(subprocess.check_output([
            "cargo", "metadata", "--locked", "--format-version", "1",
            "--filter-platform", target,
        ], cwd=repository))
        resolved = {node["id"] for node in metadata["resolve"]["nodes"]}
        for package in metadata["packages"]:
            if package["source"] is not None and package["id"] in resolved:
                packages[package["id"]] = package
    return sorted(packages.values(), key=lambda pkg: (pkg["name"], pkg["version"], pkg["source"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust_version")
    parser.add_argument("destination", type=Path)
    parser.add_argument("targets", nargs="+")
    args = parser.parse_args()

    repository = Path(__file__).resolve().parents[1]
    packages = release_packages(args.targets, repository)
    with args.destination.open("wb") as output:
        output.write(b"Oxrift license\n\n")
        output.write((repository / "LICENSE").read_bytes())
        output.write(f"\n\nThird-party notices for {', '.join(args.targets)}\n".encode("utf-8"))
        index = NoticeIndex()
        for package in packages:
            name, version = package["name"], package["version"]
            source = package["source"]
            if source.startswith("git+"):
                url, _, revision = source[4:].partition("#")
                source = f"{url.split('?', 1)[0]}#{revision}"
            else:
                source = f"https://crates.io/crates/{name}/{version}"
            license_name = package["license"] or package["license_file"]
            index.add(name, version, license_name, source, package_notices(package))

        rust_upstream = f"rust-lang/rust/{args.rust_version}"
        rust_source = f"https://github.com/rust-lang/rust/tree/{args.rust_version}"
        rust_notices = fetch_notices(rust_upstream, ("LICENSE-APACHE", "LICENSE-MIT", "COPYRIGHT"))
        index.add("Rust standard library", args.rust_version, "MIT OR Apache-2.0", rust_source, rust_notices)
        index.write(output)


if __name__ == "__main__":
    main()
