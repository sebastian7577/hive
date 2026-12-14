# Hive

> **One server, many isolated tenants.** A multi-tenant Xray (VLESS/REALITY) + Hysteria2 panel with a built-in reseller sub-panel, per-tenant traffic quotas, and process-level isolation.

> **Hive** — a young but working project. The core (multi-tenant isolation, per-tenant quotas, VLESS/REALITY + Hysteria2) is solid and runs in production; some rough edges remain. Feedback, issues and pull requests are welcome.

[中文说明](README.zh-CN.md)

---

## v1.1.3

Limit now stays paused across upgrades and restarts. When enabled, it restores tenant services and port redirects before collecting traffic, even if the configuration has not changed. Hive validates static IPv4 and IPv6 firewall snapshots in an isolated network and restores them at boot. Both panels display v1.1.3.

Use systemd with both iptables and ip6tables and network namespace support. Hive checks for changes every minute and saves again on orderly shutdown. It keeps five validated snapshots. Power loss can discard unsaved changes. Avoid competing full-table restore jobs. Native nftables, container chains and other dynamic rules need their own managers.

## v1.1.2

The Limit panel now applies explicit pause and resume requests, ignores repeated toggle requests and reports service failures. Node actions update the affected part of the page, and the quota and per-node traffic counters refresh together. Both panels display v1.1.2.

## v1.1.1

Adding, pausing, resuming and deleting users updates VLESS through the local Xray API and verifies the live user list. The panel refreshes the affected row and ignores repeated submissions with the same request ID. Existing installations of the earlier v1.1.1 build should run the updater again.

## Why Hive

General-purpose panels (3x-ui, Marzban) are **single-admin** or **shared-core multi-user**: every admin/client lives inside one Xray process and one config. Hive is built for the **reseller / multi-tenant** use case: split one server into **many tenants that cannot see each other**, each with its **own panel URL, its own proxy processes, and a total traffic quota**.

- **3x-ui** — single admin; "multi-node" means managing *other* 3x-ui instances.
- **Marzban** — shared Xray core, user-centric, multi-admin (WIP).
- **Hive** — per-tenant **separate Xray/Hysteria2 processes**, each with its own panel URL (random port + path), **process-level isolation** for the proxies (systemd sandbox + non-root + narrow root helper), and a **total quota** that auto-disables the tenant.

## Features

- **Main panel** (admin): system status, VLESS (REALITY) nodes, Hysteria2 nodes, port forwarding (中转), end-user management, per-user traffic, ufw firewall card, QR / share link / Clash-YAML export.
- **Limit (multi-tenant) panel**: every tenant gets its **own panel URL** (**random port + random path**, with isolated credentials and data) served by one multi-tenant web process, and manages **its own** VLESS/Hysteria2/forward nodes and clients, with a **total traffic quota**.
- **Quota enforcement**: when a tenant hits the quota, all of its nodes are disabled automatically.
- **Master switch**: pause/resume **all** limit services with one toggle.
- **Node control**: every node (including the ones created at install) can be paused and deleted.
- **Per-tenant isolated instances**: each tenant's Xray runs as its **own process** (`limit-xray@<tenant>`, own config + own stats API) and each Hysteria2 node as its own process too — one tenant (or protocol) failing does not take the others down. The main panel's status card can also restart the main VLESS and Hysteria2 processes independently.
- **HTTPS panels**: both panels serve TLS with an auto-generated self-signed certificate; the browser shows a one-time warning.
- **Isolation first**: each tenant's proxies run as separate sandboxed processes (exposure score down to **1.9–4.0**); the tenant web process runs as a **non-root** user and performs privileged actions only through a **narrow root helper**.
- **Sensible defaults — fewer choices.** Most node options are pre-set to high-reliability values: VLESS is always REALITY + TCP with auto-generated keys and a randomised SNI/dest; Hysteria2 uses a self-signed cert with a randomised SNI; ports are auto-picked and forwarding is TCP+UDP. In practice you just name the node — nothing else to tune, so a working node takes seconds.
- **One port, two protocols.** A VLESS node supports **both TCP and UDP** (it only *carries* UDP when needed) while Hysteria2 is UDP-only — so a VLESS node and a Hysteria2 node can share the **same port number**, and the panel does not flag it as a conflict.
- **Firewall, kept in sync for you.** Node ports are opened and reconciled automatically, per protocol — VLESS on `tcp+udp`, Hysteria2 on `udp`, forwarding on `tcp+udp` — over **IPv4 and IPv6**. Adding or removing a node only changes what is still needed, and pausing never touches the firewall.
- **Adjust a tenant's quota** from the main panel's limit card: lower it below the usage to stop a tenant instantly, raise it back to resume.

## Install

One line, on a fresh **Debian/Ubuntu** VPS (as root):

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sebastian7577/hive/main/install.sh)
```

It installs Xray-core, Hysteria2, the main panel and the multi-tenant (limit) panel, then prints the `https://` URL, the random path and the generated credentials. The certificate is self-signed, so the browser will warn once — that is expected.

Update in place (keeps your nodes, users, tenants, port, path and credentials) by running the same command again, or with the shortcut it installs:

```bash
hive
```

To remove:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sebastian7577/hive/main/install.sh) uninstall
```

## Versions

- **v1.1.3** — preserve the Limit pause state and restore tenant redirects and dual-stack firewall rules.
- **v1.1.2** — deduplicate Limit actions, check service changes and refresh node rows.
- **v1.1.1** — deduplicate user actions in the main panel and update VLESS users live.
- **v1.0.9** — traffic accounting no longer loses per-user bytes when a VLESS user and a Hysteria2 user share the same name. Hysteria2 counters are now stored under `<name>_hy2`, so the two sources no longer overwrite each other (`dict.update` used to replace the xray value with the much smaller hy2 one, which is why several users' totals never grew). The user list merges both keys, and reset/delete now clear the `_hy2` entry as well.
- **v1.0.8** — the ufw card gains a dedicated **Remark** column (the Source column no longer shows the inline `# comment`), and remarks are editable in place with ✓ / × (Enter saves, Esc cancels). ufw applies the change with `Rule updated`, so the rule keeps its number and the port never closes. Column widths were rebalanced (source sized for a full IPv6 address, remark 190px, action never wraps) and the panel widened from 1080px to 1320px.
- **v1.0.7** — the deployer now syncs the forwarding (dokodemo) tunnels from `fwd.json` into the xray config before restarting, so a restart/update can no longer come up without the `fwd-*` inbounds bound (this is what made a post-restart relay tunnel fail to start).
- **v1.0.6** — previous: a Hysteria2 node with no users bound no longer crash-loops. The generated node config always carries a usable `auth.userpass` block (hysteria rejects an empty one outright), and an enabled node with nobody bound to it is left stopped instead of being restarted forever by systemd — bind a user to it and the panel starts it. Existing nodes are untouched.
- **v1.0.5** — the masquerade / REALITY / Hysteria2 SNI pool is now **50 vetted targets**, each verified to serve TLS 1.3 + HTTP/2 and none of them blocked in mainland China (the old list still contained google/apple/wikipedia/netflix-style entries); fixed **xray failing on first start** (`open /usr/local/etc/xray/config.json: permission denied`) by keeping `/usr/local/etc/xray` traversable for the unprivileged `nobody` user the service runs as. Existing installs keep their current SNI and keys — the pool only affects new installs and newly created nodes.
- **v1.0.4** — forwarding rules get a random id (letters+digits) so their traffic counters no longer carry over across delete/re-add; deleting a forwarding rule now clears its counter.
- **v1.0.3** — fix — the "adjust quota" dialog's Cancel button now closes it.
- **v1.0.2** — firewall rules are per-protocol and auto-reconciled (VLESS → `tcp+udp`, Hysteria2 → `udp`, forwarding → `tcp+udp`, all IPv4+IPv6); the limit card gains an adjust-quota button; fixed the typeless "allow port (tcp+udp)" rule.
- **v1.0.1** — clearer wording (VLESS carries TCP+UDP), dropped the unused WebSocket/gRPC/xhttp transports, per-protocol port checks, IPv4/IPv6 + shared-base-port docs.
- **v1.0.0** — initial public release (previously labelled `v1.10`).

Install a **specific version** by appending its tag:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sebastian7577/hive/main/install.sh) v1.0.0
```

or, once installed:

```bash
hive v1.0.0
```

Without a version it installs/updates to the latest (`main`).

## Security notes

- **Credentials are random and hashed.** The install generates a random username + password and stores only a salted **PBKDF2** hash in `/opt/xray-viewer/panel_auth.json` (0600) — never in the source. You can change the password from the panel.
- **Panels are HTTPS** (self-signed cert; `Secure` cookie + HSTS). Traffic is not sent in clear text.
- **Upgrades preserve the existing firewall policy.** Fresh installs allow detected SSH ports, port 443 and the panel port. Resetting ufw requires an explicit `--reset-firewall`.
- **Hysteria2 is pinned and verified.** The binary is fetched from the official `apernet/hysteria` release and checked against a hard-coded SHA256.
- **Tenant isolation**: each tenant runs its own **Xray process** (`limit-xray@<tenant>`) and its own Hysteria2 processes in systemd sandboxes; the tenant web process is non-root and can only touch its own units/ports through `limit-helper`.
- **Sensitive files are not world-readable.** The main Xray config (REALITY private key, UUIDs) is `0640 root:xrayconf` and the main Hysteria2 certs `0640 root:hy2main`, so the tenant user cannot read the main node's secrets.
- **The root helper only touches tenant ports.** `limit-helper` refuses to open or redirect any port outside the tenant ranges (`21000–49999`) — the only exception is the panel's own base port, used purely as the redirect target — so it cannot touch `22`, `443` or the panel ports even if a tenant panel is compromised.
- **Randomised masquerade.** The REALITY target / cert CN / Hysteria2 SNI is picked per install from a pool of **50 vetted sites** — each one verified to serve TLS 1.3 + HTTP/2 and none of them filtered in mainland China, so the SNI never becomes the weak link (override with `HIVE_MASQ=…`). Every deployment picks its own, so they don't share one fingerprint.

## Architecture

```
            ┌─────────────────────────── main panel (xray-viewer, root, sandboxed) ───────────────────────────┐
 browser ─► │  admin UI · manages main xray + hysteria2 + forward + users + ufw · the "limit users" card        │
            └───────────────┬───────────────────────────────────────────────────────────────┬─────────────────┘
                            │ shared data (tenants.json, flock)                             │ toggle (start/stop)
                            ▼                                                                ▼
            ┌────────────── limit panel (limit-viewer, user: limitpanel, sandboxed) ──────────────┐
 tenant ──► │  per-tenant UI (by request port + path) · writes configs                            │
 (own port) │        │                                                                             │
            └────────┼─────────────────────────────────────────────────────────────────────────────┘
                     │ privileged calls (systemctl / ufw / iptables) over a unix socket
                     ▼
            ┌──────────── limit-helper (root, narrow allowlist API) ─────────────┐
            └────────────────────────────────────────────────────────────────────┘
                     │
        ┌────────────┴────────────┐
        ▼                         ▼
   limit-xray@<tenant>      limit-hysteria@<node>   ← one process per tenant / per hy2 node
```

**All tenant panel ports are really one shared base port.** Each tenant's **random port** is only a *virtual* entry: an iptables `REDIRECT` (in `nat/PREROUTING` + `nat/OUTPUT`) rewrites it to the single shared base port, which is the only port actually listening. So only the **base port** needs a firewall rule, and one web process serves every tenant (identified by request port + path).

## Networking (IPv4 / IPv6)

The generated **share links / QR codes / Clash-YAML use the public IPv4 address**, but the server supports **both IPv4 and IPv6** — so the same node works whether a client connects over IPv4 or IPv6.

## Isolation at a glance

`systemd-analyze security` exposure score (lower is better):

| unit | before | Hive |
|---|---|---|
| xray (main) | 9.6 UNSAFE | **2.2 OK** |
| xray-viewer (main panel) | 9.6 | **4.0 OK** |
| limit-viewer | 7.8 EXPOSED | **3.5 OK** (non-root) |
| limit-xray@<tenant> | 7.2 | **2.2 OK** |
| hysteria node | — | **1.9 OK** |

## Requirements

- Debian/Ubuntu, root, systemd.
- Python 3 + gunicorn + flask (installed by the script).
- Xray-core and Hysteria2 (installed by the script).

## License

[MIT](LICENSE)
