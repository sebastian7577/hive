"""Hive static firewall snapshots. Only boot restore may replace a live table."""
import fcntl, hashlib, json, os, re, subprocess, sys, tempfile, time
from pathlib import Path

STORE = Path('/var/lib/hive-firewall')
BOOT = Path('/run/hive-firewall.ready')
FAMILIES = ('iptables', 'ip6tables')


def run(cmd, data=None):
    proc = subprocess.run(cmd, input=data, text=True, capture_output=True, timeout=15)
    if proc.returncode or 'incompatible' in proc.stderr.lower():
        raise RuntimeError(cmd[0] + ' failed: ' + proc.stderr[:180])
    return proc.stdout


def static(text):
    # Fail2ban, WireGuard and Limit rebuild these chains independently.
    dynamic = re.compile(r'(^:|^-A |\s-[jg] )(?:f2b-\S+|wg-quick-\S+|LIMITREDIR(?:OUT)?)(?=\s|$)')
    tables = {}
    for block in re.split(r'(?m)^\*', text)[1:]:
        name, *lines = block.splitlines()
        if 'COMMIT' not in lines:
            raise ValueError('incomplete firewall export')
        chains, rules = [], []
        for line in lines[:lines.index('COMMIT')]:
            if not line or line.startswith('#') or dynamic.search(line):
                continue
            if re.search(r'(^:|^-A |\s-[jg] )(DOCKER|KUBE-|CNI-|LIBVIRT|ufw-docker)', line):
                raise ValueError('external chain owner: automatic restore refused')
            if line.startswith(':'):
                chains.append(re.sub(r' \[\d+:\d+\]$', ' [0:0]', line))
            elif line.startswith('-A '):
                rules.append(line)
            else:
                raise ValueError('unsupported rule format')
        tables[name] = '\n'.join(['*'+name, *sorted(chains), *rules, 'COMMIT'])+'\n'
    return tables


def capture():
    out = {}
    for family in FAMILIES:
        tables = static(run([family+'-save']))
        if 'filter' not in tables:
            raise ValueError('missing filter table')
        out[family] = tables
    return out


def backend():
    return [run([k, '-V']).split()[-1] for k in FAMILIES]


def write(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def apply(rules, test=False):
    for k in FAMILIES:
        data = ''.join(rules[k].values())
        run([k+'-restore', '-w', '5'] + (['--test'] if test else []), data)


def verify(rules):
    now = capture()
    for k in FAMILIES:
        for name, saved in rules[k].items():
            if now[k].get(name) != saved:
                raise RuntimeError('readback mismatch: '+k+' '+name)


def validate(rules):
    run(['unshare', '--net', sys.executable, '-I', str(Path(__file__).resolve()), 'check'],
        json.dumps(rules))


def history():
    return sorted(STORE.glob('*.json'), reverse=True)


def save():
    rules = capture()
    payload = json.dumps(dict(backend=backend(), rules=rules), sort_keys=True).encode()
    digest = hashlib.sha256(payload).hexdigest()
    old = history()
    if old and old[0].stem.endswith(digest) and old[0].read_bytes() == payload:
        return
    validate(rules)
    if capture() != rules:
        raise RuntimeError('concurrent firewall edit, retry')
    write(STORE / ('%d-%s.json' % (time.time_ns(), digest)), payload)
    for item in old[4:]:
        item.unlink()


def read_snapshot(path):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != path.stem.split('-')[-1]:
        raise ValueError('damaged snapshot')
    record = json.loads(data)
    if record['backend'] != backend():
        raise ValueError('firewall backend changed')
    return record['rules']


def restore():
    # Never replay on service restart, nor silently fall back to older access policies.
    rules = read_snapshot(history()[0])
    validate(rules)
    apply(rules, test=True)
    previous = {k: run([k+'-save']) for k in FAMILIES}
    if any(re.search(r'(?m)^:(DOCKER|CNI-|KUBE-|LIBVIRT|f2b-|wg-quick-)', s)
           for s in previous.values()):
        raise RuntimeError('dynamic owner already running')
    try:
        apply(rules)
        verify(rules)
    except Exception:
        for k, data in previous.items():
            if data:
                run([k+'-restore', '-w', '5'], data)
        raise


def main(action):
    if action == 'check':
        # Subprocess created solely by validate(). Never apply in PID 1's network.
        if os.stat('/proc/self/ns/net').st_ino == os.stat('/proc/1/ns/net').st_ino:
            raise RuntimeError('requires isolated network')
        rules = json.load(sys.stdin)
        apply(rules)
        verify(rules)
        return
    os.umask(0o077)
    STORE.mkdir(mode=0o700, exist_ok=True)
    with (STORE/'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if action == 'arm':
            save()
            write(BOOT, b'ready')
        elif action == 'boot' and not BOOT.exists():
            if Path('/run/systemd/system').exists() and run_state() not in ('initializing', 'starting'):
                raise RuntimeError('refusing late restore')
            restore()
            write(BOOT, b'ready')
        elif action == 'save':
            if not BOOT.exists():
                raise RuntimeError('boot recovery not confirmed')
            save()
        elif action == 'verify':
            rules = read_snapshot(history()[0])
            validate(rules)
            verify(rules)
        elif action != 'boot':
            raise ValueError(action)


def run_state():
    return subprocess.run(['systemctl', 'is-system-running'], text=True,
                          capture_output=True, timeout=5).stdout.strip()


if __name__ == '__main__':
    main(sys.argv[1])
