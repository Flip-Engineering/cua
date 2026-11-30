"""Configure swap from the VM's own RAM and free disk before guest work starts."""

import fcntl, json, os, re, subprocess
from pathlib import Path

MEMINFO = Path('/proc/meminfo')
SWAPS = Path('/proc/swaps')
FSTAB = Path('/etc/fstab')
STANDARD_SWAP = Path('/swapfile')
MANAGED_SWAP = Path('/var/lib/myflip/swapfile')
LOCK = Path('/run/lock/myflip-memory.lock')

def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True)

def unescape(value):
    return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), value)

def active_swap():
    return {unescape(row[0]): int(row[2]) * 1024
        for line in SWAPS.read_text().splitlines()[1:] if len(row := line.split()) >= 5}

def valid_swap(path):
    if path.is_symlink() or not path.exists(): return False
    result = subprocess.run(('blkid', '-p', '-s', 'TYPE', '-o', 'value', str(path)), capture_output=True, text=True)
    return result.returncode == 0 and result.stdout.strip() == 'swap'

def vm_memory():
    LOCK.parent.mkdir(parents=True, exist_ok=True)
    with LOCK.open('a') as lock, FSTAB.open('a+') as fstab:
        fcntl.flock(lock, fcntl.LOCK_EX)
        fcntl.flock(fstab, fcntl.LOCK_EX)
        fstab.seek(0)
        original = fstab.read()
        entries = [line.split() for line in original.splitlines() if line.strip() and not line.lstrip().startswith('#')]
        configured = {unescape(row[0]): row for row in entries if len(row) >= 4}
        appended = []

        def persist(path):
            name = str(path)
            if name not in configured:
                escaped = name.replace('\\', r'\134').replace(' ', r'\040').replace('\t', r'\011')
                appended.append(escaped + ' none swap defaults 0 0\n')
                configured[name] = [escaped, 'none', 'swap', 'defaults']

        # Respect an explicit noauto choice and preserve all existing fstab bytes.
        candidates = {Path(name) for name, row in configured.items()
            if row[2] == 'swap' and name.startswith('/') and 'noauto' not in row[3].split(',')}
        candidates.update((STANDARD_SWAP, MANAGED_SWAP))
        for path in sorted(candidates, key=str):
            row = configured.get(str(path))
            if row and (row[2] != 'swap' or 'noauto' in row[3].split(',')): continue
            if valid_swap(path):
                if str(path) not in active_swap(): run('swapon', str(path))
                persist(path)
        for name in active_swap():
            path = Path(name)
            if path.is_file() and not path.is_symlink() and name not in configured: persist(path)

        memory = int(re.search(r'^MemTotal:\s+(\d+)\s+kB$', MEMINFO.read_text(), re.M)[1]) * 1024
        active = active_swap()
        MANAGED_SWAP.parent.mkdir(parents=True, exist_ok=True)
        disk = os.statvfs(MANAGED_SWAP.parent)
        headroom = memory
        available = max(0, disk.f_bavail * disk.f_frsize - headroom)
        page = os.sysconf('SC_PAGE_SIZE')
        deficit = max(0, memory - sum(active.values()))
        # The swap header consumes one page. Existing swap within that page of
        # the target needs no supplement; mkswap requires at least ten pages.
        requested = max(10 * page, deficit + page) if deficit > page else 0
        budget = min(requested, available) // page * page
        if budget < 10 * page: budget = 0
        created = 0
        if budget and not MANAGED_SWAP.exists() and not MANAGED_SWAP.is_symlink():
            # Exclusive creation is the only format path; user files are retained.
            descriptor = os.open(MANAGED_SWAP, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, 'wb') as output:
                try:
                    os.posix_fallocate(output.fileno(), 0, budget)
                except OSError:
                    remaining = budget
                    zeros = bytes(1024 * 1024)
                    while remaining:
                        amount = min(remaining, len(zeros))
                        output.write(zeros[:amount]); remaining -= amount
                output.flush(); os.fsync(output.fileno())
            run('mkswap', str(MANAGED_SWAP))
            run('swapon', str(MANAGED_SWAP))
            persist(MANAGED_SWAP)
            created = budget

        if appended:
            fstab.seek(0, 2)
            if original and not original.endswith('\n'): fstab.write('\n')
            fstab.writelines(appended)
            fstab.flush(); os.fsync(fstab.fileno())

        active = active_swap()
        print(json.dumps({'isolation': 'vm', 'memory_bytes': memory, 'swap_bytes': sum(active.values()),
            'created_swap_bytes': created, 'disk_headroom_bytes': headroom,
            'swap_target_bytes': memory, 'swap_target_met': sum(active.values()) >= memory - page}))

if __name__ == '__main__':
    vm_memory()
