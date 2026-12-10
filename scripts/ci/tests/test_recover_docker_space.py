import contextlib
import importlib.util
import os
from pathlib import Path
import socket
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("recover_space", ROOT / "libs/cua/scripts/recover-docker-space.py")
recovery = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(recovery)


def stopped(name):
    return {"Name": "/" + name, "State": {"Status": "created", "Running": False, "Paused": False,
                                           "StartedAt": "0001-01-01T00:00:00Z"}}


class Names:
    def __init__(self):
        self.containers = {"original": stopped("owner"), "new": stopped("stage")}
        self.fail_on = None

    def container(self, key, missing=False):
        result = self.containers.get(key)
        if result is None:
            result = next((v for v in self.containers.values() if v["Name"] == "/" + key), None)
        if result is None and not missing:
            raise KeyError(key)
        return result

    def rename(self, key, name):
        if self.fail_on == (key, name):
            raise ValueError("interrupted")
        self.containers[key]["Name"] = "/" + name


class RecoveryTests(unittest.TestCase):
    def test_only_the_two_selected_supervisor_values_change(self):
        contents = (b"; /run/supervisor.sock\r\n[unix_http_server]\r\n"
                    b"  file = /run/supervisor.sock ; keep this comment\r\nchmod=0700\r\n"
                    b"[program:owner]\r\nfile=/run/supervisor.sock\r\nuser=private-user\r\n"
                    b"[supervisorctl]\r\nServerURL: unix:///run/supervisor.sock\r\n")
        expected = contents.replace(b"file = /run/", b"file = /dev/cua-").replace(b"unix:///run/", b"unix:///dev/cua-")
        self.assertEqual(recovery.supervisor_config(contents), expected)
        with self.assertRaisesRegex(ValueError, "owner-customized"):
            recovery.supervisor_config(contents.replace(b"file = /run/supervisor.sock", b"file = /run/owner.sock"))
        with self.assertRaisesRegex(ValueError, "private to root"):
            recovery.supervisor_config(contents.replace(b"chmod=0700", b"chmod=0770"))
        with self.assertRaisesRegex(ValueError, "single stock socket path"):
            recovery.supervisor_config(contents.replace(b"  file =", b"other=owner setting\r\n  file ="))
        with self.assertRaisesRegex(ValueError, "multiline"):
            recovery.supervisor_config(contents.replace(b"chmod=0700", b"    extra setting\r\nchmod=0700"))
        with self.assertRaisesRegex(ValueError, "owner-customized"):
            recovery.supervisor_config(contents.replace(b".sock ;", b".sock;"))
        with self.assertRaisesRegex(ValueError, "unambiguously|more than once"):
            recovery.supervisor_config(contents + b"[supervisorctl]\nserverurl=unix:///run/supervisor.sock\n")

    def test_only_the_two_bounded_daemon_log_defaults_may_be_added(self):
        original = {"Type": "json-file", "Config": {"mode": "blocking"}}
        bounded = {"mode": "blocking", "max-file": "5", "max-size": "100m"}
        self.assertTrue(recovery.added_log_rotation(original, {"Type": "json-file", "Config": bounded}))
        self.assertTrue(recovery.added_log_rotation(
            {"Type": "json-file", "Config": {}},
            {"Type": "json-file", "Config": {"max-file": "5", "max-size": "100m"}},
        ))
        for staged in ({"Type": "local", "Config": bounded},
                       {"Type": "json-file", "Config": {**bounded, "max-file": "6"}},
                       {"Type": "json-file", "Config": {**bounded, "max-size": "120m"}},
                       {"Type": "json-file", "Config": {**bounded, "compress": "true"}},
                       {"Type": "json-file", "Config": {**bounded, "mode": "non-blocking"}},
                       {"Type": "json-file", "Config": {"max-file": "5", "max-size": "100m"}}):
            with self.subTest(staged=staged):
                self.assertFalse(recovery.added_log_rotation(original, staged))
        for original_option in ("max-size", "max-file"):
            self.assertFalse(recovery.added_log_rotation(
                {"Type": "json-file", "Config": {original_option: bounded[original_option]}},
                {"Type": "json-file", "Config": {"max-file": "5", "max-size": "100m"}},
            ))

    def test_a_registered_gvisor_wins_and_a_required_one_cannot_fall_back(self):
        self.assertEqual(recovery.choose_runtime({"runc": {}, "runsc": {}}, "1"), "runsc")
        self.assertEqual(recovery.choose_runtime({"runc": {}, "runsc": {}}, ""), "runsc")
        with self.assertRaisesRegex(ValueError, "requires gVisor"):
            recovery.choose_runtime({"runc": {}}, "1")
        self.assertEqual(recovery.choose_runtime({"runc": {}}, ""), "runc")

    def test_recovered_guest_gets_the_same_mount_capability_as_a_new_gvisor_guest(self):
        source = {"Config": {"Labels": {}}, "HostConfig": {"CapAdd": None, "CapDrop": ["MKNOD"]}}
        network = {"name": "cua-t-test", "mac": "02:00:00:00:00:01"}
        for selected, capabilities in (("runsc", ["SYS_ADMIN"]), ("runc", None)):
            with self.subTest(runtime=selected):
                _, host = recovery.expected_config(source, {**network, "runtime": selected}, {})
                self.assertEqual(host["CapAdd"], capabilities)
                self.assertEqual(host["CapDrop"], ["MKNOD", "NET_RAW"])
        self.assertIsNone(source["HostConfig"]["CapAdd"])

    def test_a_failed_second_rename_restores_the_original_name(self):
        engine = Names()
        state = {"source": "original", "candidate": "new", "stage": "stage", "backup": "saved", "verified": {"n": 7}}
        engine.fail_on = ("new", "owner")
        with patch.object(recovery, "canonical_tree", return_value=state["verified"]), \
             patch.object(recovery, "check_candidate", return_value=engine.container("new")), \
             patch.object(recovery, "ensure_network"):
            with self.assertRaisesRegex(ValueError, "^interrupted$"):
                recovery.place(engine, "owner", state, {}, True)
        self.assertEqual(engine.container("original")["Name"], "/owner")
        self.assertEqual(engine.container("new")["Name"], "/stage")

    def test_changed_staging_files_prevent_both_renames(self):
        engine = Names()
        state = {"source": "original", "candidate": "new", "stage": "stage", "backup": "saved", "verified": {"n": 7}}
        with patch.object(recovery, "canonical_tree", side_effect=[state["verified"], {"n": 8}]), \
             patch.object(recovery, "check_candidate", return_value=engine.container("new")):
            with self.assertRaisesRegex(ValueError, "candidate filesystem has changed"):
                recovery.place(engine, "owner", state, {}, True)
        self.assertEqual(engine.container("original")["Name"], "/owner")
        self.assertEqual(engine.container("new")["Name"], "/stage")

    def test_rollback_keeps_the_parked_newer_copy(self):
        engine = Names()
        engine.rename("original", "saved")
        engine.rename("new", "owner")
        state = {"source": "original", "candidate": "new", "stage": "stage", "backup": "saved", "verified": {"n": 7}}
        with patch.object(recovery, "canonical_tree", return_value=state["verified"]) as check:
            recovery.place(engine, "owner", state, {}, False)
        check.assert_called_once_with(engine, "original")
        self.assertEqual(engine.container("original")["Name"], "/owner")
        self.assertEqual(engine.container("new")["Name"], "/stage")

    @unittest.skipUnless(sys.platform == "linux", "Linux filesystem recovery")
    def test_cold_socket_entries_keep_metadata_and_remain_unbound(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            first, second = work / "original", work / "new"
            first.mkdir()
            second.mkdir()
            original = first / "endpoint"
            with socket.socket(socket.AF_UNIX) as instance:
                instance.bind(str(original))
            original.chmod(0o660)
            os.link(original, first / "alias")
            os.utime(original, ns=(1713550000123456789, 1713550000123456789))
            engine = Names()

            @contextlib.contextmanager
            def tree(_engine, key):
                handle = os.open(work / key, os.O_DIRECTORY)
                try:
                    yield handle
                finally:
                    os.close(handle)

            with patch.object(recovery, "root_files", tree):
                sockets = []
                expected = recovery.canonical_tree(engine, "original", sockets)
                recovery.restore_sockets(engine, "original", "new", sockets)
                self.assertEqual(expected, recovery.canonical_tree(engine, "new"))
            restored = second / "endpoint"
            self.assertTrue(stat.S_ISSOCK(restored.stat().st_mode))
            self.assertEqual(restored.stat().st_ino, (second / "alias").stat().st_ino)
            with socket.socket(socket.AF_UNIX) as client:
                self.assertNotEqual(client.connect_ex(str(restored)), 0)


if __name__ == "__main__":
    unittest.main()
