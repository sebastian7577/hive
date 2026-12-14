"""Hive — limit-helper: the narrow root helper for the limit panel.

Runs as root and listens on /run/limit-helper.sock (0660 root:limitpanel). It
exposes only a small allowlist of privileged operations — start/stop a
`limit-xray` / `limit-hysteria@*` unit, allow/delete a ufw port, and rebuild the
iptables port-redirect chains — so the tenant web process never needs root.

See README.md.
"""

import json, os, re, socket, subprocess, threading, ipaddress, sys

SOCK = "/run/limit-helper.sock"
SERVER_IP_FILE = "/opt/limit/server_ip"
PANEL_PORT_FILE = "/opt/limit/panel_port"

UNIT_RE = re.compile(r"^limit-(xray@[A-Za-z0-9._-]+|xray|hysteria@[A-Za-z0-9._@-]+)(\.service)?$")

# Only ports that belong to tenants may be touched through the helper, and only
# in the ranges the panel hands out. Everything else (22, 443, the panel ports,
# system ports, ...) is refused even if the tenant web app is compromised.
TENANT_RANGES = ((21000, 21999), (22000, 29999), (30000, 30999), (40000, 49999))
TENANT_PANEL_RANGE = (40000, 49999)
BASE_RANGE = (50000, 60000)


def _port_owned(port, ranges):
    return any(lo <= port <= hi for lo, hi in ranges)


def _run(args, timeout=30):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or ""), (r.stderr or "")
    except Exception as e:
        return 1, "", str(e)


def _server_ip():
    try:
        return open(SERVER_IP_FILE).read().strip()
    except Exception:
        return ""


def _base_port():
    """The panel's actual base port (so redirects work even if it's outside the
    default 50000-60000 range, e.g. a port restored from an older install)."""
    try:
        return int(open(PANEL_PORT_FILE).read().strip())
    except Exception:
        return 0


_nat_lock = threading.Lock()


def _iptables_redir(base, ports):
    # Only touch our two chains; do not flush the NAT table.
    ports = sorted(set(ports) - {base})
    ip = _server_ip() if ports else ''
    if ip:
        ip = str(ipaddress.IPv4Address(ip))
    targets = [('PREROUTING', 'LIMITREDIR', ''),
               ('OUTPUT', 'LIMITREDIROUT', (' -d '+ip+'/32') if ip else '')]

    def changes():
        current = subprocess.check_output(['iptables-save', '-t', 'nat'],
                                          timeout=5, text=True).splitlines()
        ops = []
        for hook, chain, dest in targets:
            jump = '-A '+hook+' -j '+chain
            want = ['-A %s%s -p tcp -m tcp --dport %d -j REDIRECT --to-ports %d'
                    % (chain, dest, p, base) for p in ports if dest or hook == 'PREROUTING']
            have = [s for s in current if s.startswith('-A '+chain+' ')]
            if have != want:
                ops.extend([':'+chain+' - [0:0]', '-F '+chain, *want])
            n = current.count(jump)
            if n != int(bool(want)):
                ops.extend(['-D '+jump[3:]] * n)
                if want:
                    ops.append('-I '+hook+' 1 -j '+chain)
        return ops

    with _nat_lock:
        ops = changes()
        if ops:
            data = '\n'.join(['*nat', *ops, 'COMMIT', ''])
            subprocess.run(['iptables-restore','-w','5','--noflush'], input=data,
                           capture_output=True, timeout=10, text=True, check=True)
            if changes():
                raise RuntimeError('Limit NAT readback mismatch')
    return 0, 'ok', ''


def handle(req):
    op = req.get("op")
    if os.path.exists("/opt/limit/.paused"):
        raise ValueError("Limit paused")
    if op == "systemctl":
        action = req.get("action"); unit = req.get("unit", "")
        if action not in ("restart", "start", "stop", "enable", "disable"):
            raise ValueError("bad action")
        if not UNIT_RE.match(unit):
            raise ValueError("bad unit")
        args = ["systemctl", action]
        if action == "disable":
            args.append("--now")
        args.append(unit)
        return _run(args)
    if op == "ufw":
        action = req.get("action"); port = int(req.get("port")); proto = req.get("proto", "tcp")
        if action not in ("allow", "delete"):
            raise ValueError("bad action")
        if not (1 <= port <= 65535) or not _port_owned(port, TENANT_RANGES):
            raise ValueError("port %s not owned by a tenant" % port)
        if proto not in ("tcp", "udp"):
            raise ValueError("bad proto")
        spec = "%d/%s" % (port, proto)
        result = _run(["ufw"] + ([] if action == "allow" else ["delete"]) + ["allow", spec])
        if not result[0]:
            _run(["systemctl", "start", "--no-block", "hive-firewall-save.service"])
        return result
    if op == "iptables_redir":
        base = int(req.get("base"))
        ports = [int(p) for p in (req.get("ports") or [])]
        want = _base_port()
        if not (1 <= base <= 65535) or (want and base != want) or (not want and not _port_owned(base, (BASE_RANGE,))):
            raise ValueError("bad base")
        for p in ports:
            if not (1 <= p <= 65535) or not _port_owned(p, (TENANT_PANEL_RANGE,)):
                raise ValueError("port %d not a tenant panel port" % p)
        return _iptables_redir(base, ports)
    raise ValueError("unknown op")


def _client(conn):
    try:
        data = b""
        while b"\n" not in data and len(data) < 65536:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        req = json.loads(data.decode().strip() or "{}")
        try:
            rc, out, err = handle(req)
            resp = {"ok": rc == 0, "out": out, "err": err}
        except Exception as e:
            resp = {"ok": False, "err": str(e)}
    except Exception as e:
        resp = {"ok": False, "err": str(e)}
    try:
        conn.sendall((json.dumps(resp) + "\n").encode())
    except Exception:
        pass
    conn.close()


def main():
    try:
        os.unlink(SOCK)
    except Exception:
        pass
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(SOCK)
    try:
        import grp
        os.chown(SOCK, 0, grp.getgrnam("limitpanel").gr_gid)
    except Exception:
        pass
    os.chmod(SOCK, 0o660)
    s.listen(16)
    notify = os.environ.get("NOTIFY_SOCKET")
    if notify:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as ready:
            ready.sendto(b"READY=1", notify.replace("@", "\0", 1) if notify.startswith("@") else notify)
    while True:
        try:
            conn, _ = s.accept()
            threading.Thread(target=_client, args=(conn,), daemon=True).start()
        except Exception:
            pass


if __name__ == "__main__":
    if sys.argv[1:] == ["clear"]:
        _iptables_redir(0, [])
    else:
        main()

