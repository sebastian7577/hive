#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
if systemctl is-enabled --quiet nftables.service || systemctl is-active --quiet nftables.service; then
    echo "Native nftables detected. Leave existing policy under its owner." >&2
    exit 1
fi
if [ "${1:-}" = --preflight ]; then
    if [ -f /opt/xray-viewer/app.py ]; then
        # Reject incompatible existing policies before changing either panel.
        python3 -B -c 'import firewall as fw; fw.validate(fw.capture())'
    fi
    exit 0
fi
install -d -m 755 /usr/local/libexec/hive
install -m 755 firewall.py /usr/local/libexec/hive/firewall.py
# Installation records the live policy. Never run a restore on this boot.
python3 -I /usr/local/libexec/hive/firewall.py arm
install -m 644 hive-firewall*.service hive-firewall-save.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now hive-firewall.service hive-firewall-save.timer
python3 -I /usr/local/libexec/hive/firewall.py verify
