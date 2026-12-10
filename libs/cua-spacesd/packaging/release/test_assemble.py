# SPDX-License-Identifier: FSL-1.1-MIT
# Copyright (c) 2026 Cua AI, Inc.
import hashlib
import tempfile
import unittest
from pathlib import Path

from assemble import assemble, required_assets


class ReleaseAssemblyTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.artifacts = self.root / "artifacts"
        self.build = self.artifacts / "build"
        self.build.mkdir(parents=True)
        self.release = self.root / "release"
        self.payloads = required_assets(flip=True) | {
            "flip-runsc-v1-x86_64.tar.gz",
            "flip-runsc-v1-aarch64.tar.gz",
            "flip-qemu-v1-x86_64.tar.gz",
        }
        for name in self.payloads:
            self.add_payload(name, self.build)

    def add_payload(self, name, directory):
        data = name.encode()
        (directory / name).write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        (directory / f"{name}.sha256").write_text(f"{digest}  {name}\n")

    def test_manifest_covers_all_payloads(self):
        assemble(self.artifacts, self.release, flip=True)
        lines = (self.release / "SHA256SUMS").read_text().splitlines()
        names = [line.split("  ")[1] for line in lines]
        self.assertEqual(names, sorted(self.payloads))

    def test_missing_guest_or_cli_prevents_assembly(self):
        for name in ("flip-hcs-guest-x86_64.tar.gz", "cua-spaces-cli-aarch64-apple-darwin"):
            with self.subTest(name=name):
                (self.build / name).unlink()
                with self.assertRaisesRegex(ValueError, name):
                    assemble(self.artifacts, self.release, flip=True)
                self.assertFalse(self.release.exists())
                self.add_payload(name, self.build)

    def test_requires_one_runsc_per_architecture(self):
        self.add_payload("flip-runsc-v2-aarch64.tar.gz", self.build)
        with self.assertRaisesRegex(ValueError, "exactly one flip-runsc archive for aarch64"):
            assemble(self.artifacts, self.release, flip=True)

    def test_rejects_tampered_payload(self):
        name = "cua-netgw-NOTICE.txt"
        (self.build / name).write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, f"invalid payload or checksum: {name}"):
            assemble(self.artifacts, self.release, flip=True)

    def test_rejects_colliding_build_artifacts(self):
        second = self.artifacts / "second"
        second.mkdir()
        self.add_payload("cua-netgw-NOTICE.txt", second)
        with self.assertRaisesRegex(ValueError, "duplicate release file"):
            assemble(self.artifacts, self.release, flip=True)


if __name__ == "__main__":
    unittest.main()
