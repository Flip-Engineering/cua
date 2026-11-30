"""Exercise the VM Xorg setup without loading a module or starting an X server."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


FILES = Path(__file__).resolve().parents[1] / "files"


class WorkInputStartupTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.trace = self.root / "trace"
        self.config = self.root / "xorg.conf"
        self.env = {
            **os.environ,
            "PATH": f"{self.root}:{os.defpath}",
            "TRACE": str(self.trace),
        }

    def stand_in(self, name, script):
        command = self.root / name
        command.write_text("#!/bin/sh\n"
                           'printf "%s %s\\n" "${0##*/}" "$*" >> "$TRACE"\n'
                           + script)
        command.chmod(0o755)

    def prepare(self, *, owner_ok=True, desktop_can_write=False,
                resolution="1440x900", modeline=True):
        self.stand_in("modprobe", 'test "$*" = "uinput"\n')
        self.stand_in("udevadm",
                      'test "$*" = "trigger --settle --action=add --subsystem-match=misc --sysname-match=uinput"\n')
        self.stand_in("runuser", 'case "$*" in\n'
            f'  "-u cua-uinput -- test -w /dev/uinput") exit {int(not owner_ok)} ;;\n'
            f'  "-u cua -- test -w /dev/uinput") exit {int(not desktop_can_write)} ;;\n'
            '  *) exit 2 ;;\nesac\n')
        self.stand_in("cvt", 'printf \'Modeline "%sx%s" 1 2 3 4\\n\' "$1" "$2"\n'
                      if modeline else "exit 0\n")
        return subprocess.run(
            ["bash", FILES / "prepare-xorg.sh", self.config],
            env={**self.env, "CUA_RESOLUTION": resolution}, capture_output=True,
            text=True, timeout=5,
        )

    def test_setup_prepares_xorg_after_the_private_device_is_ready(self):
        result = self.prepare()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.trace.read_text().splitlines(), [
            "modprobe uinput",
            "udevadm trigger --settle --action=add --subsystem-match=misc --sysname-match=uinput",
            "runuser -u cua-uinput -- test -w /dev/uinput",
            "runuser -u cua -- test -w /dev/uinput",
            "cvt 1440 900",
        ])
        config = self.config.read_text()
        self.assertIn('Modes "1440x900"', config)
        self.assertIn('Driver "libinput"', config)
        self.assertIn('Option "DontVTSwitch" "true"', config)
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o644)

    def test_setup_stops_if_the_device_is_missing_or_desktop_writable(self):
        for settings in ({"owner_ok": False}, {"desktop_can_write": True}):
            with self.subTest(**settings):
                result = self.prepare(**settings)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("not restricted", result.stderr)
                self.assertFalse(self.config.exists())

    def test_setup_rejects_invalid_geometry_and_missing_modeline(self):
        for settings in ({"resolution": "wrong"}, {"modeline": False}):
            with self.subTest(**settings):
                result = self.prepare(**settings)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.config.exists())

    def test_wait_retries_until_the_display_accepts_a_connection(self):
        self.stand_in("xdpyinfo", '''
if [ -e "$TRACE.ready" ]; then
    test "$*" = "-display :17"
else
    exit 1
fi
''')
        self.stand_in("sleep", ': > "$TRACE.ready"\n')
        subprocess.run(["bash", FILES / "wait-xorg.sh"],
            env={**self.env, "CUA_DISPLAY": ":17"}, check=True, timeout=5)
        self.assertEqual(self.trace.read_text().splitlines(), [
            "xdpyinfo -display :17", "sleep 0.1", "xdpyinfo -display :17"])


if __name__ == "__main__":
    unittest.main()
