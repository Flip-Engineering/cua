# SPDX-License-Identifier: FSL-1.1-MIT
# Copyright (c) 2026 Cua AI, Inc.
from __future__ import annotations

import argparse
import hashlib
import re
import shutil
from pathlib import Path

CLI_TARGETS = (
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
    "x86_64-pc-windows-msvc.exe",
)
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]*")
SUM_LINE = re.compile(r"([0-9a-f]{64}) [ *]([A-Za-z0-9][A-Za-z0-9_.+-]*)\r?\n?")


def required_assets(flip: bool) -> set[str]:
    assets = {"cua-spacesd-macos-universal.app.zip"}
    targets = (
        ("unknown-linux-gnu", "linux"),
        ("unknown-linux-musl", "linux-static"),
        ("apple-darwin", "macos"),
    )
    for triple, alias in targets:
        for arch in ("x86_64", "aarch64"):
            base = f"cua-spacesd-{arch}-{triple}"
            assets.update((base, base + ".tar.gz", f"cua-spacesd-{alias}-{arch}.tar.gz"))
    assets.update(
        (
            "cua-spacesd-x86_64-pc-windows-msvc.exe",
            "cua-spacesd-x86_64-pc-windows-msvc.zip",
            "cua-spacesd-windows-x86_64.tar.gz",
            "cua-cursor-theme-x86_64-unknown-linux-gnu",
            "cua-netgw-x86_64-pc-windows-msvc.exe",
            "cua-netgw-NOTICE.txt",
            "cua-netgw-Apache-2.0-gvisor-tap-vsock.txt",
            "LICENSE-FSL-1.1-MIT",
        )
    )
    assets.update(f"cua-spaces-cli-{target}" for target in CLI_TARGETS)
    if flip:
        assets.update(("flip-hcs-guest-x86_64.tar.gz", "flip-runsc-bulletins.json"))
    return assets


def hash_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def assemble(artifacts: Path, output: Path, flip: bool) -> None:
    files = {}
    for path in sorted(artifacts.glob("*/*")):
        if not path.is_file() or path.is_symlink() or not NAME.fullmatch(path.name):
            raise ValueError(f"invalid release artifact entry: {path}")
        if path.name in files:
            raise ValueError(f"duplicate release file: {path.name} ({files[path.name].parent}, {path.parent})")
        files[path.name] = path

    payloads = {name for name in files if not name.endswith(".sha256")}
    if "SHA256SUMS" in payloads or any(name.endswith(".sigstore.json") for name in payloads):
        raise ValueError("release artifacts include a manifest or a signature from a build job")
    missing = required_assets(flip) - payloads
    if missing:
        raise ValueError(f"missing required release assets: {', '.join(sorted(missing))}")
    if flip:
        for prefix, arch in (("runsc", "x86_64"), ("runsc", "aarch64"), ("qemu", "x86_64")):
            pattern = re.compile(rf"flip-{prefix}-[A-Za-z0-9._-]+-{arch}\.tar\.gz")
            if sum(bool(pattern.fullmatch(name)) for name in payloads) != 1:
                raise ValueError(f"require exactly one flip-{prefix} archive for {arch}")

    sums = {name + ".sha256" for name in payloads}
    if sums != files.keys() - payloads:
        raise ValueError(f"missing or orphaned checksum files: {', '.join(sorted(sums ^ (files.keys() - payloads)))}")

    manifest = []
    for name in sorted(payloads):
        match = SUM_LINE.fullmatch(files[name + ".sha256"].read_text(encoding="ascii"))
        if files[name].stat().st_size == 0 or not match or match[2] != name or hash_file(files[name]) != match[1]:
            raise ValueError(f"invalid payload or checksum: {name}")
        manifest.append(f"{match[1]}  {name}\n")

    output.mkdir()
    for name, path in files.items():
        shutil.move(path, output / name)
    (output / "SHA256SUMS").write_text("".join(manifest), encoding="ascii")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("artifacts", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--flip", action="store_true")
    args = parser.parse_args()
    try:
        assemble(args.artifacts, args.output, args.flip)
    except ValueError as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
