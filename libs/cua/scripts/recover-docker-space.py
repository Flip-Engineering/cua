#!/usr/bin/env python3
"""Keep a stopped Docker Space's original container while securing its replacement."""
import argparse
import configparser
from contextlib import contextmanager
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import struct
import sys
import tempfile
import uuid
from urllib.parse import quote, urlencode


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class LocalDocker(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", blocksize=512 * 1024)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self.path)


class Engine:
    def __init__(self, path):
        self.path = path

    @contextmanager
    def request(self, method, route, body=None, archive=False, missing=False):
        connection = LocalDocker(self.path)
        try:
            if body is not None and not archive:
                body = json.dumps(body).encode()
            headers = {"Content-Type": "application/x-tar" if archive else "application/json"}
            connection.request(method, route, body, headers, encode_chunked=hasattr(body, "read"))
            response = connection.getresponse()
            if missing and response.status == 404:
                yield None
            else:
                require(200 <= response.status < 300, f"Docker rejected {method} {route.partition('?')[0]} ({response.status})")
                yield response
        finally:
            connection.close()

    def json(self, method, route, body=None, missing=False):
        with self.request(method, route, body, missing=missing) as response:
            if response is None:
                return None
            data = response.read()
            return json.loads(data) if data else None

    def container(self, name, missing=False):
        return self.json("GET", "/containers/" + quote(name, safe="") + "/json", missing=missing)

    def rename(self, ident, name):
        self.json("POST", "/containers/" + ident + "/rename?" + urlencode({"name": name}))

    def upload(self, ident, contents):
        query = urlencode({"path": "/", "copyUIDGID": "true", "noOverwriteDirNonDir": "false"})
        with self.request("PUT", f"/containers/{ident}/archive?{query}", contents, archive=True) as response:
            response.read()


def stopped(container):
    state = container["State"]
    return state["Status"] in ("created", "exited") and not state["Running"] and not state["Paused"]


def same_name(container, name):
    return container["Name"] == "/" + name


def saved_tree(home, name):
    path = home / "docker" / "egress" / (name + ".json")
    if not path.exists():
        return None
    return json.loads(path.read_text()).get("tree")


def network_config(home, name):
    # These are cua-vmm's home_tag_for, tree_of, tree_network, mac_for and tree_alias.
    home_tag = digest(os.fsencode(home))[:12]
    tree = saved_tree(home, name) or name
    if tree.startswith("local:"):
        root = tree.removeprefix("local:")
        require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", root), "Invalid saved local tree.")
        tree = saved_tree(home, root) or tree
    key = digest(f"{home_tag}:{tree}".encode())[:12]
    mac = "02:" + hashlib.sha256(f"mac:{home_tag}:{name}".encode()).digest()[:5].hex(":")

    def dns_label(value):
        label = re.sub(r"[^a-z0-9]+", "-", value.rsplit(":", 1)[-1].lower()).strip("-")
        return label[:63].rstrip("-") or "space"

    return {
        "name": "cua-t-" + key, "home": home_tag, "tree": tree, "mac": mac,
        "alias": dns_label(name) + "." + dns_label(tree),
    }


def choose_runtime(registered, requirement):
    # cua-vmm's default for a non-GPU container without sidecars.
    if "runsc" in registered:
        return "runsc"
    require(requirement.strip() not in {"1", "true", "yes", "on"},
            "The enrolled daemon requires gVisor, but its Docker engine has no registered runsc.")
    require("runc" in registered, "The enrolled engine has no supported OCI runtime.")
    return "runc"


def enrolled_runtime(engine, home, daemon_socket):
    # Read only the policy keys of the process serving this enrolled Unix
    # socket. A root shell can have a different environment from its service.
    with socket.socket(socket.AF_UNIX) as client:
        client.connect(str(daemon_socket))
        pid, _, _ = struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        program = Path(os.readlink(f"/proc/{pid}/exe")).name
        require(program in {"cua", "cua-local", "cua-spaces-cli", "cua-daemon"},
                "The socket peer is not an enrolled Cua daemon executable.")
        allowed = {b"CUA_HOME", b"HOME", b"DOCKER_HOST", b"CUA_SECURE_DEFAULT", b"CUA_REQUIRE_GVISOR"}
        settings = {}
        for entry in Path(f"/proc/{pid}/environ").read_bytes().split(b"\x00"):
            key, _, value = entry.partition(b"=")
            if key in allowed:
                settings[os.fsdecode(key)] = os.fsdecode(value)
    configured_home = settings.get("CUA_HOME")
    default_home = Path(settings.get("HOME", "/")) / (".cua-local" if program == "cua-local" else ".cua")
    require(home == Path(configured_home or default_home), "The daemon and selected Space use different Cua homes.")
    endpoint = settings.get("DOCKER_HOST") or "unix:///var/run/docker.sock"
    require(endpoint.startswith("unix://") and os.path.samefile(endpoint.removeprefix("unix://"), engine.path),
            "The enrolled daemon uses a different Docker engine.")
    require(settings.get("CUA_SECURE_DEFAULT", "").strip().lower() not in {"0", "false", "off", "no"},
            "The enrolled daemon does not have Secure Spaces active.")
    return choose_runtime(engine.json("GET", "/info")["Runtimes"], settings.get("CUA_REQUIRE_GVISOR", ""))


def checked_source(engine, name, expected, settings):
    source = engine.container(expected)
    require(source["Id"] == expected and same_name(source, name) and stopped(source),
            "Expected the named original container to be stopped at the supplied full ID.")
    config, host = source["Config"], source["HostConfig"]
    labels = config.get("Labels") or {}
    require(labels.get("cua.vmm.backend") == "container" and labels.get("ai.cua.managed") == "true"
            and labels.get("ai.cua.kind") == "sandbox" and labels.get("ai.cua.home") == settings["home"],
            "The original container does not identify a managed sandbox in this Cua home.")
    require(not any((source.get("Mounts"), config.get("Volumes"), host.get("Binds"), host.get("Mounts"),
                     host.get("VolumesFrom"), host.get("Tmpfs"))), "Mounted data requires a separate migration.")
    require(host.get("Runtime") == "runc" and not any((host.get("Privileged"), host.get("CapAdd"),
            host.get("Devices"), host.get("DeviceRequests"), host.get("DeviceCgroupRules"),
            host.get("AutoRemove"), host.get("PublishAllPorts"), host.get("Links"),
            host.get("PidMode"), host.get("UTSMode"))) and host.get("IpcMode", "") in ("", "private")
            and (host.get("RestartPolicy") or {}).get("Name", "no") in ("", "no"),
            "Recovery supports a private, stopped runc sandbox with manual restart and no added devices or capabilities.")
    require(not any("unconfined" in value for value in host.get("SecurityOpt") or []),
            "Unconfined security profiles require a separate migration.")
    require(host.get("NetworkMode") in ("bridge", "default")
            and set(source["NetworkSettings"]["Networks"]) == {"bridge"}, "Expected the legacy default bridge.")
    require(all(binding.get("HostIp") in ("127.0.0.1", "::1")
                for entries in (host.get("PortBindings") or {}).values() for binding in entries or []),
            "Published ports must already be loopback-only.")
    image = engine.json("GET", "/images/" + quote(config["Image"], safe="") + "/json")
    require(image["Id"] == source["Image"], "The original image reference no longer names its immutable image.")
    filters = json.dumps({"label": ["cua.sandbox.sidecar-of=" + name]})
    sidecars = engine.json("GET", "/containers/json?" + urlencode({"all": "1", "filters": filters}))
    require(not sidecars, "Sidecars must migrate with their network namespace.")
    return source


def ensure_network(engine, spec):
    route = "/networks/" + spec["name"]
    network = engine.json("GET", route, missing=True)
    labels = {"ai.cua.tree": spec["tree"], "ai.cua.home": spec["home"]}
    if network is None:
        engine.json("POST", "/networks/create", {
            "Name": spec["name"], "Driver": "bridge", "EnableIPv6": False,
            "Options": {"com.docker.network.bridge.enable_icc": "true"}, "Labels": labels,
        })
        network = engine.json("GET", route)
    require(network["Driver"] == "bridge" and not network["EnableIPv6"] and not network["Internal"]
            and all(network["Labels"].get(k) == v for k, v in labels.items())
            and (network.get("Options") or {}).get("com.docker.network.bridge.enable_icc") == "true",
            "The expected network exists with a different owner, driver or isolation configuration.")


@contextmanager
def root_files(engine, ident):
    # The Engine owns mounting and unmounting. The open export holds its
    # merged view. Cold filesystem repairs use this view only in a verified,
    # never-started replacement and anchor every operation on directory fds.
    graph = engine.container(ident).get("GraphDriver") or {}
    require(graph.get("Name") == "overlay2", "This Linux host recovery requires Docker's overlay2 driver.")
    mount = Path((graph.get("Data") or {}).get("MergedDir") or "")
    require(mount.is_absolute() and mount.name == "merged", "Docker did not report a merged filesystem path.")
    with engine.request("GET", f"/containers/{ident}/export"):
        require(os.path.ismount(mount), "Run on the Linux engine host with access to its mounted filesystem.")
        root = os.open(mount, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            yield root
        finally:
            os.close(root)


def xattrs(path, follow):
    if isinstance(path, int):
        names = os.listxattr(path)
        return {key: os.getxattr(path, key).hex() for key in names}
    names = os.listxattr(path, follow_symlinks=follow)
    return {key: os.getxattr(path, key, follow_symlinks=follow).hex() for key in names}


def file_metadata(value, attributes):
    return [value.st_mode, value.st_uid, value.st_gid, value.st_mtime_ns, attributes]


def canonical_tree(engine, ident, sockets=None):
    records = {}
    groups = {}
    hardlinks = {}
    def fail(error):
        raise error

    with root_files(engine, ident) as root:
        base = os.fstat(root)
        records["."] = file_metadata(base, xattrs(root, False))
        # overlay2 assigns a fresh mount-root mtime on each export of even
        # the same stopped container. Every entry below it keeps its mtime.
        records["."][3] = None
        for directory, dirs, files, parent in os.fwalk(".", dir_fd=root, onerror=fail, follow_symlinks=False):
            require(os.fstat(parent).st_dev == base.st_dev, "A nested mount requires a separate migration.")
            for name in dirs + files:
                item = os.stat(name, dir_fd=parent, follow_symlinks=False)
                relative = os.path.normpath(os.path.join(directory, name))
                proc_path = f"/proc/self/fd/{parent}/{name}"
                details = file_metadata(item, xattrs(proc_path, False))
                if item.st_nlink > 1 and not stat.S_ISDIR(item.st_mode):
                    hardlinks.setdefault((item.st_dev, item.st_ino), []).append(relative)
                if stat.S_ISSOCK(item.st_mode) and sockets is not None:
                    parent_stat = os.fstat(parent)
                    sockets.append((directory, name, item, details[4], (parent_stat.st_atime_ns, parent_stat.st_mtime_ns)))
                if stat.S_ISREG(item.st_mode):
                    key = (item.st_dev, item.st_ino)
                    if key not in groups:
                        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOATIME, dir_fd=parent)
                        with os.fdopen(fd, "rb") as stream:
                            opened = os.fstat(stream.fileno())
                            require((opened.st_dev, opened.st_ino) == key, "A source entry changed during inspection.")
                            content = hashlib.file_digest(stream, "sha256").hexdigest()
                        groups[key] = content
                    details.extend([item.st_size, groups[key]])
                elif stat.S_ISLNK(item.st_mode):
                    details.append(os.readlink(name, dir_fd=parent))
                elif stat.S_ISBLK(item.st_mode) or stat.S_ISCHR(item.st_mode):
                    details.append(item.st_rdev)
                records[relative] = details
    for paths in hardlinks.values():
        if len(paths) > 1:
            representative = min(paths)
            for path in paths:
                records[path].append(representative)
    result = hashlib.sha256()
    for name in sorted(records):
        result.update(json.dumps([name, records[name]], sort_keys=True, separators=(",", ":")).encode() + b"\n")
    return {"entries": len(records), "sha256": result.hexdigest()}


@contextmanager
def guest_directory(root, directory):
    current = os.dup(root)
    try:
        for part in Path(directory).parts:
            require(part not in ("/", ".."), "Invalid guest directory.")
            child = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=current)
            os.close(current)
            current = child
        yield current
    finally:
        os.close(current)


def restore_sockets(engine, source, target, sockets):
    if not sockets:
        return
    candidate = engine.container(target)
    require(source != target and stopped(candidate) and candidate["State"]["StartedAt"].startswith("0001-"),
            "Socket entries can be restored only to the never-started replacement.")
    originals = {}
    parent_times = {}
    # Tar has no Unix socket entry. The Engine pins only this new container's
    # merged mount. mknod makes an inert inode without binding or connecting.
    with root_files(engine, target) as root:
        for directory, name, item, attrs, times in sockets:
            key = (item.st_dev, item.st_ino)
            with guest_directory(root, directory) as parent:
                try:
                    existing = os.stat(name, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    existing = None
                if existing is not None:
                    require(stat.S_ISSOCK(existing.st_mode), "A restored socket would replace another file type.")
                elif key in originals:
                    old_directory, old_name = originals[key]
                    with guest_directory(root, old_directory) as old_parent:
                        os.link(old_name, name, src_dir_fd=old_parent, dst_dir_fd=parent, follow_symlinks=False)
                else:
                    os.mknod(name, stat.S_IFSOCK | 0o600, dir_fd=parent)
                originals[key] = (directory, name)
                os.chown(name, item.st_uid, item.st_gid, dir_fd=parent, follow_symlinks=False)
                os.chmod(name, stat.S_IMODE(item.st_mode), dir_fd=parent, follow_symlinks=False)
                path = f"/proc/self/fd/{parent}/{name}"
                for attr, value in attrs.items():
                    os.setxattr(path, attr, bytes.fromhex(value), follow_symlinks=False)
                os.utime(name, ns=(item.st_atime_ns, item.st_mtime_ns), dir_fd=parent, follow_symlinks=False)
                parent_times[directory] = times
        for directory, times in parent_times.items():
            with guest_directory(root, directory) as parent:
                os.utime(parent, ns=times)


def remove_deleted(engine, source, target):
    # Archive upload merges existing directories. Remove precisely the base
    # entries missing from the source instead of rebuilding their ancestors.
    changes = engine.json("GET", f"/containers/{source}/changes") or []
    deleted = [change["Path"] for change in changes if change["Kind"] == 2]
    with root_files(engine, target) as root:
        for name in sorted(deleted, key=lambda path: path.count("/")):
            parts = name.removeprefix("/").split("/")
            require(name.startswith("/") and all(part not in {"", ".", ".."} for part in parts),
                    "An invalid guest removal was reported.")
            try:
                with guest_directory(root, "/".join(parts[:-1])) as parent:
                    value = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
                    if stat.S_ISDIR(value.st_mode):
                        require(shutil.rmtree.avoids_symlink_attacks, "This host needs fd-based directory removal.")
                        shutil.rmtree(parts[-1], dir_fd=parent)
                    else:
                        os.unlink(parts[-1], dir_fd=parent)
            except FileNotFoundError:
                # The Docker diff can include descendants of removed directories.
                pass


def copy_unmounted_config(engine, source, target):
    # Docker's archive writer sees the runtime bind even on a stopped
    # container. Write the unmodified original underneath it. The mounted
    # copy is private and never exposed to this filesystem transfer.
    with (root_files(engine, source) as left, root_files(engine, target) as right,
          guest_directory(left, "etc/supervisor") as src, guest_directory(right, "etc/supervisor") as dst):
        flags = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOATIME
        original = os.open("supervisord.conf", flags | os.O_RDONLY, dir_fd=src)
        with os.fdopen(original, "rb") as inp:
            info = os.fstat(original)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                    "A hard-linked or nonregular supervisor configuration requires a separate migration.")
            dest = os.open("supervisord.conf", flags | os.O_WRONLY, dir_fd=dst)
            with os.fdopen(dest, "wb") as out:
                existing = os.fstat(dest)
                require(stat.S_ISREG(existing.st_mode) and existing.st_nlink == 1,
                        "The replacement supervisor configuration is not a single regular file.")
                os.ftruncate(dest, 0)
                shutil.copyfileobj(inp, out)
                out.flush()
                os.fchown(dest, info.st_uid, info.st_gid)
                os.fchmod(dest, stat.S_IMODE(info.st_mode))
                attrs = os.listxattr(original)
                for attr in set(os.listxattr(dest)) - set(attrs):
                    os.removexattr(dest, attr)
                for attr in attrs:
                    os.setxattr(dest, attr, os.getxattr(original, attr))
                os.utime(dest, ns=(info.st_atime_ns, info.st_mtime_ns))
                os.fsync(dest)


def copy_tree(engine, source, target, mounted_config=False):
    candidate = engine.container(target)
    require(source != target and stopped(candidate) and candidate["State"]["StartedAt"].startswith("0001-"),
            "Copying requires a separate, never-started replacement.")
    remove_deleted(engine, source, target)
    if mounted_config:
        copy_unmounted_config(engine, source, target)
    # Docker export omits ordinary extended attributes. GNU tar reads the
    # engine's pinned merged view and emits them for Docker's archive writer.
    with root_files(engine, source) as root:
        command = ["tar", "--create", "--file=-", "--format=pax", "--numeric-owner",
                   "--xattrs", "--xattrs-include=*", "--acls", "--selinux", "--one-file-system",
                   "--sparse", "--atime-preserve=system", "--directory", f"/proc/self/fd/{root}"]
        if mounted_config:
            command.append("--exclude=." + SUPERVISOR_CONF)
        command.append(".")
        with subprocess.Popen(command, pass_fds=(root,), stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as archive:
            try:
                engine.upload(target, archive.stdout)
            finally:
                archive.stdout.close()
            require(archive.wait() == 0, "The filesystem archive failed. The original is still retained.")


def save(path, state):
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as out:
        json.dump(state, out, sort_keys=True, indent=2)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, path)
    directory = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def expected_config(source, network, state):
    config = dict(source["Config"])
    config["Labels"] = {**config["Labels"], "ai.cua.mac": network["mac"]}
    if state.get("reservation"):
        config["Labels"]["ai.cua.recovery"] = state["reservation"]
    host = dict(source["HostConfig"])
    host["NetworkMode"] = network["name"]
    host["Runtime"] = network["runtime"]
    host["CapDrop"] = sorted(set(host.get("CapDrop") or []) | {"NET_RAW"})
    if host["Runtime"] == "runsc":
        # Match the normal gVisor create path. The guest volume helper
        # needs this capability inside gVisor's sandbox to remount FUSE.
        host["CapAdd"] = ["SYS_ADMIN"]
    if network.get("supervisor_view"):
        host["Binds"] = [network["supervisor_view"]]
    return config, host


STOCK_LINUX_IMAGE = "sha256:868dca03ec0a5aa1c9250c70dc3ebfaa99c6a509e34132eedfb59a5273b4c3ad"
SUPERVISOR_CONF = "/etc/supervisor/supervisord.conf"


def supervisor_config(contents):
    targets = {
        (b"unix_http_server", b"file"): (b"/run/supervisor.sock", b"/dev/cua-supervisor.sock"),
        (b"supervisorctl", b"serverurl"): (b"unix:///run/supervisor.sock", b"unix:///dev/cua-supervisor.sock"),
    }
    # Check INI semantics independently of the byte-preserving replacement.
    # Never report a parser exception: it can include the original line.
    parsed = configparser.RawConfigParser(inline_comment_prefixes=(";", "#"))
    try:
        parsed.read_string(contents.decode("latin-1"))
        mode = int(parsed.get("unix_http_server", "chmod", fallback="0700"), 8)
        owner = parsed.get("unix_http_server", "chown", fallback="").split(":", 1)[0]
        service_user = parsed.get("supervisord", "user", fallback="root")
    except (ValueError, configparser.Error):
        raise ValueError("The private supervisor configuration could not be read unambiguously.") from None
    require(not mode & 0o077 and owner in {"", "root", "0"} and service_user in {"root", "0"},
            "The existing supervisor control socket must be private to root.")
    seen = set()
    sections = set()
    current = None
    lines = []
    target_indent = None
    for line in contents.splitlines(keepends=True):
        meaningful = line.strip(b" \t\r\n")
        if meaningful and not meaningful.startswith((b";", b"#")):
            indent = len(line) - len(line.lstrip(b" \t"))
            require(target_indent is None or indent <= target_indent,
                    "A multiline supervisor socket setting requires separate review.")
            target_indent = None
        section = re.fullmatch(rb"[ \t]*\[([^]\r\n]+)\][ \t]*(?:[;#][^\r\n]*)?(?:\r\n|\n|\r)?", line)
        if section:
            current = section[1]
            if current in (b"unix_http_server", b"supervisorctl"):
                require(current not in sections, "A supervisor socket section occurs more than once.")
                sections.add(current)
        option = re.fullmatch(rb"([ \t]*)([\w.-]+)([ \t]*[=:][ \t]*)([^\r\n]*)(\r\n|\n|\r)?", line)
        if option and (key := (current, option[2].lower())) in targets:
            old, new = targets[key]
            value = re.fullmatch(re.escape(old) + rb"([ \t]*|[ \t]+[;#][^\r\n]*)", option[4])
            require(key not in seen and value is not None, "A supervisor socket key is duplicated or owner-customized.")
            seen.add(key)
            target_indent = len(option[1])
            line = option[1] + option[2] + option[3] + new + value[1] + (option[5] or b"")
        lines.append(line)
    require(seen == set(targets), "The expected two supervisor socket keys are missing.")
    for (section, option), (old, _) in targets.items():
        require(parsed.get(section.decode(), option.decode(), fallback="") == old.decode(),
                "A supervisor socket key does not describe a single stock socket path.")
    return b"".join(lines)


def supervisor_view(engine, source, network, folder, requested):
    runtime = engine.json("GET", "/info")["Runtimes"].get("runsc") or {}
    affected = (network["runtime"] == "runsc" and source["Image"] == STOCK_LINUX_IMAGE
                and "--overlay2=none" in (runtime.get("runtimeArgs") or [])
                and source["Config"].get("Cmd") == ["/opt/cua/desktop/entrypoint.sh"])
    if not affected:
        require(not requested, "The stock supervisor compatibility option does not apply to this image and runtime.")
        return None
    require(requested, "This stock Linux image needs --stock-linux-supervisor on the persistent gVisor rootfs.")
    with root_files(engine, source["Id"]) as root, guest_directory(root, "etc/supervisor") as parent:
        fd = os.open("supervisord.conf", os.O_RDONLY | os.O_NOFOLLOW | os.O_NOATIME | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            details = os.fstat(stream.fileno())
            require(stat.S_ISREG(details.st_mode), "The guest's active supervisor configuration is not a regular file.")
            original = stream.read()
    corrected = supervisor_config(original)
    network["supervisor_digests"] = {"source": digest(original), "derived": digest(corrected)}
    # A specific owner may have customized every other setting in this file.
    # Keep the derived copy inside this operator's private directory and
    # preserve the guest file's original read access through the mount.
    path = folder / ("supervisor-" + source["Id"] + "-" + digest(corrected) + ".conf")
    access = stat.S_IMODE(details.st_mode) & 0o555
    if path.exists():
        result = path.lstat()
        require(stat.S_ISREG(result.st_mode) and result.st_uid == details.st_uid and result.st_gid == details.st_gid
                and stat.S_IMODE(result.st_mode) == access and path.read_bytes() == corrected,
                "The private supervisor view has changed.")
    else:
        with tempfile.NamedTemporaryFile("wb", dir=folder, delete=False) as temp:
            temp.write(corrected)
            temp.flush()
            os.fchown(temp.fileno(), details.st_uid, details.st_gid)
            os.fchmod(temp.fileno(), access)
            os.fsync(temp.fileno())
        os.replace(temp.name, path)
    return str(path) + ":" + SUPERVISOR_CONF + ":ro"


BOUNDED_JSON_LOG_ROTATION = {"max-file": "5", "max-size": "100m"}


def added_log_rotation(original, staged):
    # Docker fills missing json-file options from its current engine
    # defaults on create. An explicit prior option must always survive.
    if not isinstance(original, dict) or original.get("Type") != "json-file":
        return False
    options = original.get("Config")
    if not isinstance(options, dict) or not BOUNDED_JSON_LOG_ROTATION.keys().isdisjoint(options):
        return False
    return staged == {**original, "Config": {**options, **BOUNDED_JSON_LOG_ROTATION}}


def check_candidate(engine, source, network, state):
    candidate = engine.container(state["candidate"])
    config, host = expected_config(source, network, state)
    actual_host = dict(candidate["HostConfig"])
    # The daemon can report its default as null or false after a create.
    host["OomKillDisable"] = bool(host.get("OomKillDisable"))
    actual_host["OomKillDisable"] = bool(actual_host.get("OomKillDisable"))
    if added_log_rotation(host.get("LogConfig"), actual_host.get("LogConfig")):
        host["LogConfig"] = actual_host["LogConfig"]
    require(candidate["Image"] == source["Image"] and candidate["Config"] == config
            and actual_host == host,
            "The staged immutable image, process configuration or host configuration is different.")
    require(set(candidate["NetworkSettings"]["Networks"]) == {network["name"]},
            "The staged container is outside the expected Cua tree.")
    return candidate


def prepare(engine, name, source, network, state, path):
    ident = source["Id"]
    if not state.get("candidate"):
        require(not engine.container(state["backup"], missing=True), "The rollback name is already in use.")
        existing = engine.container(state["stage"], missing=True)
        if existing:
            require(state.get("reservation") and existing["Config"]["Labels"].get("ai.cua.recovery")
                    == state["reservation"], "The staging name belongs to a different container.")
            state["candidate"] = existing["Id"]
        else:
            state["reservation"] = uuid.uuid4().hex
            save(path, state)
            ensure_network(engine, network)
            config, host = expected_config(source, network, state)
            config["HostConfig"] = host
            config["NetworkingConfig"] = {"EndpointsConfig": {
                network["name"]: {"MacAddress": network["mac"], "Aliases": [network["alias"]]},
            }}
            saved = engine.json("POST", "/containers/create?" + urlencode({"name": state["stage"]}), config)
            state["candidate"] = saved["Id"]
        save(path, state)
    candidate = check_candidate(engine, source, network, state)
    require(same_name(candidate, state["stage"]) and stopped(candidate)
            and candidate["State"]["StartedAt"].startswith("0001-"), "The staging container has already run or moved.")
    if added_log_rotation(source["HostConfig"].get("LogConfig"), candidate["HostConfig"].get("LogConfig")):
        state["added_json_file_rotation"] = BOUNDED_JSON_LOG_ROTATION
        print("The replacement rotates its Docker json-file logs at 100m and retains five files.", flush=True)
    print("Checking the stopped original filesystem.", flush=True)
    sockets = []
    original = canonical_tree(engine, ident, sockets)
    print("Copying into the stopped replacement.", flush=True)
    copy_tree(engine, ident, candidate["Id"], bool(network.get("supervisor_view")))
    restore_sockets(engine, ident, candidate["Id"], sockets)
    restored = canonical_tree(engine, candidate["Id"])
    require(original == restored, "The complete cold filesystem check differs. Both containers have been retained.")
    require(stopped(engine.container(ident)) and stopped(engine.container(candidate["Id"])),
            "A container changed state during verification.")
    state.update({"verified": original, "source_image": source["Image"], "socket_entries": len(sockets)})
    save(path, state)
    print(f"Verified {original['entries']} entries, SHA-256 {original['sha256']}.", flush=True)


def place(engine, name, state, network, activate):
    require(state.get("verified"), "Prepare and verify the replacement first.")
    source, candidate = state["source"], state["candidate"]
    original = engine.container(source)
    restored = check_candidate(engine, original, network, state) if activate else engine.container(candidate)
    require(stopped(original) and stopped(restored), "Stop both exact containers before changing their names.")
    left, right = (source, candidate) if activate else (candidate, source)
    parked = state["backup"] if activate else state["stage"]
    current = state["stage"] if activate else state["backup"]
    a, b = engine.container(left), engine.container(right)
    if same_name(a, parked) and same_name(b, name):
        return
    require(same_name(b, current) and (same_name(a, name) or same_name(a, parked)),
            "The container names have changed outside this recovery.")
    # Files can be changed with Docker cp while a container is stopped.
    require(canonical_tree(engine, source) == state["verified"], "The retained original has changed since preparation.")
    if activate:
        require(canonical_tree(engine, candidate) == state["verified"],
                "The candidate filesystem has changed since preparation. Both copies have been retained.")
        ensure_network(engine, network)
    require(stopped(engine.container(source)) and stopped(engine.container(candidate)),
            "A container changed state while verifying the cutover.")
    if same_name(a, name):
        engine.rename(left, parked)
    try:
        engine.rename(right, name)
    except Exception:
        if engine.container(name, missing=True) is None and same_name(engine.container(left), parked):
            engine.rename(left, name)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["prepare", "activate", "rollback"])
    parser.add_argument("name", help="exact local Space name, without local:")
    parser.add_argument("--source-id", required=True, help="full immutable ID of the stopped original container")
    parser.add_argument("--cua-home", type=Path, required=True, help="absolute home of the enrolled Cua runtime")
    parser.add_argument("--docker-socket", type=Path, required=True, help="the enrolled runtime's local engine socket")
    parser.add_argument("--stock-linux-supervisor", action="store_true", help="use the read-only stock Linux supervisor fix on its affected immutable gVisor image")
    parser.add_argument("--daemon-socket", type=Path, help="enrolled Cua daemon socket (default CUA_HOME/cua.sock)")
    args = parser.parse_args()
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", args.name)
            and re.fullmatch(r"[0-9a-f]{64}", args.source_id), "Supply an exact Space name and full source ID.")
    require(args.cua_home.is_absolute() and args.cua_home.is_dir() and args.docker_socket.is_absolute()
            and args.docker_socket.is_socket(), "An existing absolute Cua home and local Docker socket are required.")
    require(sys.platform == "linux" and os.geteuid() == 0, "Run as root on the Linux Docker Engine host.")
    os.umask(0o077)
    engine = Engine(str(args.docker_socket))
    settings = network_config(args.cua_home, args.name)
    if args.action != "rollback":
        daemon_socket = args.daemon_socket or args.cua_home / "cua.sock"
        require(daemon_socket.is_absolute() and daemon_socket.is_socket(), "The enrolled Cua daemon socket is required.")
        settings["runtime"] = enrolled_runtime(engine, args.cua_home, daemon_socket)
    folder = args.cua_home / "docker" / "offline-recovery"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    require(not folder.is_symlink() and folder.stat().st_uid == os.geteuid() and folder.stat().st_mode & 0o077 == 0,
            "The recovery receipt directory must be private to the running operator.")
    lock_path = folder / (args.name + ".lock")
    with os.fdopen(os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = folder / (args.name + ".json")
        docker_id = engine.json("GET", "/info")["ID"]
        if path.exists():
            state = json.loads(path.read_text())
            require(state["source"] == args.source_id and state["engine"] == docker_id,
                    "The receipt identifies a different original container or Docker engine.")
        else:
            require(args.action == "prepare", "This Cua home has no prepared recovery for that Space.")
            suffix = args.source_id[:16]
            state = {"source": args.source_id, "engine": docker_id, "stage": "cua-recovery-stage-" + suffix,
                     "backup": "cua-recovery-original-" + suffix}
        if args.action != "rollback":
            if state.get("candidate"):
                require(state.get("runtime") == settings["runtime"], "The enrolled runtime differs from the prepared one.")
            state["runtime"] = settings["runtime"]
            if args.action == "prepare" or state.get("candidate"):
                original = (checked_source(engine, args.name, args.source_id, settings) if args.action == "prepare"
                            else engine.container(args.source_id))
                opted = args.stock_linux_supervisor or state.get("stock_supervisor", False)
                settings["supervisor_view"] = supervisor_view(engine, original, settings, folder, opted)
                state["stock_supervisor"] = bool(settings["supervisor_view"])
                if settings.get("supervisor_digests"):
                    if state.get("candidate"):
                        require(state.get("supervisor_config") == settings["supervisor_digests"], "The owner supervisor configuration changed after staging.")
                    state["supervisor_config"] = settings["supervisor_digests"]
        if args.action == "prepare":
            prepare(engine, args.name, original, settings, state, path)
        else:
            place(engine, args.name, state, settings, args.action == "activate")
        print(f"{args.action} completed. Private receipt: {path}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, http.client.HTTPException) as error:
        sys.exit(str(error))
