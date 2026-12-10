"""Run the VM boot and image provisioning programs with stand-in commands and files."""
import contextlib
import io
import json
import os
import socket
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock
from types import SimpleNamespace


PROVISIONING = Path(__file__).resolve().parents[2] / "common/vm/files/work-input"
MEMORY_SCRIPT = PROVISIONING / "configure-memory.py"


class GuestPrivilegeTest(unittest.TestCase):
    def test_image_hardening_seals_sudo_and_removes_privileged_groups(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            calls = root / "calls"
            grant = root / "90-cua"
            grant.write_text("a desktop sudo grant")

            def fake(name, body):
                script = root / name
                script.write_text("#!/bin/sh\n" + body)
                script.chmod(0o755)

            fake("id", 'case "$*" in "-u") echo 0 ;; "-nG cua") echo "cua sudo video docker" ;; *) exit 1 ;; esac\n')
            for program in ("dpkg-statoverride", "gpasswd"):
                fake(program, 'printf "%s %s\\n" "${0##*/}" "$*" >> "$CALLS"\n')
            script = (PROVISIONING / "harden-desktop.sh").read_text().replace(
                "/etc/sudoers.d/90-cua", str(grant))
            env = {**os.environ, "PATH": f"{root}:{os.defpath}", "CALLS": str(calls)}
            result = subprocess.run(["sh", "-c", script], env=env, capture_output=True,
                text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(grant.exists())
            self.assertEqual(calls.read_text().splitlines(), [
                "dpkg-statoverride --update --add root root 0750 /usr/bin/sudo",
                "gpasswd -d cua sudo", "gpasswd -d cua docker",
            ])

    def test_a_desktop_user_cannot_run_image_hardening(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            command = root / "id"
            command.write_text("#!/bin/sh\necho 1000\n")
            command.chmod(0o755)
            env = {**os.environ, "PATH": f"{root}:{os.defpath}"}
            script = PROVISIONING / "harden-desktop.sh"
            self.assertTrue(script.is_file())
            result = subprocess.run(["sh", script], env=env, capture_output=True,
                text=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)


class DriverUnitTest(unittest.TestCase):
    def service(self):
        settings = {}
        for line in (PROVISIONING / "cua-spacesd.conf").read_text().splitlines():
            if line and not line.startswith(("#", "[")):
                key, _, value = line.partition("=")
                settings.setdefault(key, []).append(value)
        return settings

    def test_driver_can_start_a_command_as_root(self):
        # cua-spacesd switches a child to another user itself when it holds CAP_SETUID and
        # CAP_SETGID (process.run_as), and signals it with CAP_KILL.
        ambient = self.service()["AmbientCapabilities"]
        self.assertEqual(ambient[0], "")
        self.assertEqual(set(ambient[-1].split()), {"CAP_SETUID", "CAP_SETGID", "CAP_KILL"})

    def test_a_command_switched_to_root_keeps_roots_capabilities(self):
        # A bounding set or no_new_privs on the driver's unit would clamp the capabilities of
        # every command it starts, so a command switched to root would hold almost none.
        settings = self.service()
        self.assertNotIn("CapabilityBoundingSet", settings)
        self.assertNotIn("NoNewPrivileges", settings)


class DriverStartupTest(unittest.TestCase):
    def test_capability_bearing_launcher_reads_only_root_configured_desktop_settings(self):
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory)
            marker = runtime / "user-script"
            (runtime / "desktop.env").write_text(f'DISPLAY=:99\n: > "{marker}"\n')
            mode = runtime / "token-mode.sh"
            mode.write_text("cua_await_token_file() { return 1; }\n")
            binary = runtime / "spacesd"
            binary.write_text('#!/bin/sh\nprintf "%s\\n" "$DISPLAY" "$DBUS_SESSION_BUS_ADDRESS"\n')
            binary.chmod(0o755)
            source = (Path(__file__).resolve().parents[1] / "files/start-spacesd.sh").read_text()
            source = source.replace("/opt/cua/bin/env-token-mode.sh", str(mode))
            env = {
                **os.environ, "CUA_WORK_INPUT": "1", "CUA_DISPLAY": ":23",
                "CUA_SPACESD_BIN": str(binary), "CUA_ENV_TOKEN": "fixture",
                "CUA_DESKTOP_RUNTIME_DIR": str(runtime),
            }
            directory_fd = os.open(runtime, os.O_DIRECTORY)
            try:
                with socket.socket(socket.AF_UNIX) as bus:
                    # sockaddr_un is shorter than the CI checkout path.
                    bus.bind(f"/proc/self/fd/{directory_fd}/bus")
                    result = subprocess.run(["bash", "-c", source], env=env,
                        capture_output=True, text=True, timeout=5)
            finally:
                os.close(directory_fd)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(marker.exists())
            self.assertEqual(result.stdout.splitlines()[-2:], [":23", f"unix:path={runtime}/bus"])


class LinuxMemoryTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.paths = {name: self.root / name for name in ('meminfo', 'swaps', 'fstab', 'standard', 'managed/swapfile', 'lock/memory.lock')}
        self.paths['meminfo'].write_text('MemTotal: 8192 kB\n')
        self.paths['swaps'].write_text('Filename Type Size Used Priority\n')
        self.paths['fstab'].write_text('# user filesystem configuration\n')
        self.valid, self.active, self.commands = set(), {}, []
        self.disk = SimpleNamespace(f_blocks=100 * 1024, f_bavail=80 * 1024, f_frsize=1024)

    def swapfile(self, name, mib, *, active=False, valid=True):
        path = self.paths[name]
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('wb') as output: output.truncate(mib * 1024 * 1024)
        if valid: self.valid.add(str(path))
        if active:
            self.active[str(path)] = path.stat().st_size - 4096
            self.write_swaps()
        return path

    def write_swaps(self):
        self.paths['swaps'].write_text('Filename Type Size Used Priority\n' + ''.join(
            f'{path} file {size // 1024} 0 -2\n' for path, size in self.active.items()))

    def execute_program(self):
        replacements = dict(zip(('/proc/meminfo', '/proc/swaps', '/etc/fstab', '/swapfile',
            '/var/lib/myflip/swapfile', '/run/lock/myflip-memory.lock'), self.paths.values()))
        program = MEMORY_SCRIPT.read_text()
        for source, path in replacements.items(): program = program.replace(f"Path('{source}')", f'Path({str(path)!r})')
        def command(args, **_kwargs):
            self.commands.append(tuple(args))
            output, code = '', 0
            if args[0] == 'blkid':
                output, code = ('swap\n', 0) if args[-1] in self.valid else ('', 2)
            elif args[0] == 'mkswap': self.valid.add(args[1])
            elif args[0] == 'swapon':
                self.assertIn(args[1], self.valid)
                self.active[args[1]] = Path(args[1]).stat().st_size - 4096
                self.write_swaps()
            else: self.fail(f"Unexpected root operation: {args}")
            return subprocess.CompletedProcess(args, code, output, '')
        output = io.StringIO()
        with mock.patch('subprocess.run', side_effect=command), mock.patch('os.statvfs', return_value=self.disk), \
                mock.patch('os.sysconf', return_value=4096), \
                mock.patch('os.posix_fallocate', side_effect=lambda fd, offset, size: __import__('os').ftruncate(fd, size), create=True), \
                contextlib.redirect_stdout(output):
            exec(compile(program, '<guest memory setup>', 'exec'), {'__name__': '__main__'})
        import json
        return json.loads(output.getvalue())

    def test_valid_existing_swap_is_enabled_persisted_and_never_reformatted(self):
        path = self.swapfile('standard', 8)
        before = path.read_bytes()
        first = self.execute_program()
        self.assertTrue(first['swap_target_met'])
        self.assertEqual(first['created_swap_bytes'], 0)
        self.assertEqual(path.read_bytes(), before)
        self.assertIn(str(path) + ' none swap defaults 0 0\n', self.paths['fstab'].read_text())
        self.assertFalse(any(cmd[0] == 'mkswap' for cmd in self.commands))
        self.commands.clear()
        self.execute_program()
        self.assertFalse(any(cmd[0] == 'swapon' or cmd == ('systemctl', 'daemon-reload') for cmd in self.commands))

    def test_fresh_swap_scales_with_ram_and_available_disk_headroom(self):
        for memory, free, expected in ((8, 80, 8 * 1024 * 1024 + 4096), (16, 80, 16 * 1024 * 1024 + 4096), (48, 50, 2 * 1024 * 1024)):
            with self.subTest(memory=memory, free=free):
                self.setUp()
                self.paths['meminfo'].write_text(f'MemTotal: {memory * 1024} kB\n')
                self.disk.f_bavail = free * 1024
                report = self.execute_program()
                self.assertEqual(report['created_swap_bytes'], expected)
                self.assertEqual(report['disk_headroom_bytes'], memory * 1024 * 1024)
                self.assertGreaterEqual(free * 1024 * 1024 - expected, report['disk_headroom_bytes'])
                self.assertEqual(self.paths['managed/swapfile'].stat().st_mode & 0o777, 0o600)
                self.assertEqual([cmd for cmd in self.commands if cmd[0] == 'mkswap'], [('mkswap', str(self.paths['managed/swapfile']))])

    def test_user_swap_noauto_and_occupied_paths_are_preserved(self):
        active = self.swapfile('standard', 2, active=True)
        disabled = self.root / 'user-disabled.swap'
        disabled.write_bytes(b'user-owned swap bytes')
        self.valid.add(str(disabled))
        original = f'# user choice\n{active} none swap defaults 0 0\n{disabled} none swap noauto 0 0\n'
        self.paths['fstab'].write_text(original)
        report = self.execute_program()
        self.assertEqual(report['created_swap_bytes'], 6 * 1024 * 1024 + 8192)
        self.assertTrue(self.paths['fstab'].read_text().startswith(original))
        self.assertEqual(disabled.read_bytes(), b'user-owned swap bytes')
        self.assertNotIn(str(disabled), self.active)
        self.assertFalse(any(cmd == ('mkswap', str(active)) or cmd == ('swapon', str(disabled)) for cmd in self.commands))

    def test_low_disk_or_occupied_managed_file_retains_files(self):
        self.disk.f_bavail = 4 * 1024
        report = self.execute_program()
        self.assertFalse(report['swap_target_met'])
        self.assertFalse(self.paths['managed/swapfile'].exists())
        self.assertFalse(any(cmd[0] == 'systemctl' for cmd in self.commands))
        self.paths['managed/swapfile'].write_bytes(b'user file at managed path')
        self.disk.f_bavail = 80 * 1024
        self.commands.clear()
        self.execute_program()
        self.assertEqual(self.paths['managed/swapfile'].read_bytes(), b'user file at managed path')
        self.assertFalse(any(cmd[0] in ('mkswap', 'swapon') for cmd in self.commands))

    def test_less_than_mkswap_minimum_available_disk_creates_no_invalid_swap(self):
        self.disk.f_bavail = 8192 + 20  # one RAM of headroom plus five pages
        report = self.execute_program()
        self.assertFalse(report['swap_target_met'])
        self.assertEqual(report['created_swap_bytes'], 0)
        self.assertFalse(self.paths['managed/swapfile'].exists())
        self.assertFalse(any(cmd[0] == 'mkswap' for cmd in self.commands))



if __name__ == "__main__":
    unittest.main()
