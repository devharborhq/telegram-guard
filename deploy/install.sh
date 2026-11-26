#!/usr/bin/env bash
# Installs the guard bot on an Ubuntu/Debian server and runs it 24/7 as a systemd service.
# Usage (on the server, as root, from the repository folder):  bash deploy/install.sh
# Required next to this script's parent folder: guard.py, release_digest.py, requirements.txt,
# config.json (and guard.db if you are moving an existing installation).
set -euo pipefail

SOURCE="$(cd "$(dirname "$0")/.." && pwd)"
TARGET=/opt/telegram-guard
SERVICE=telegram-guard
RUN_USER=telegram-guard

for f in guard.py release_digest.py requirements.txt config.json; do
  [ -f "$SOURCE/$f" ] || { echo "ERROR: $f not found in $SOURCE"; exit 1; }
done

apt-get update -qq
apt-get install -y -qq python3 python3-venv fonts-noto-color-emoji fonts-dejavu-core unattended-upgrades
# Install security updates automatically
dpkg-reconfigure -f noninteractive unattended-upgrades

# Run the bot as a separate, unprivileged user
id -u "$RUN_USER" >/dev/null 2>&1 || useradd --system --home "$TARGET" --shell /usr/sbin/nologin "$RUN_USER"
mkdir -p "$TARGET"
cp "$SOURCE/guard.py" "$SOURCE/release_digest.py" "$SOURCE/requirements.txt" "$TARGET/"
# Seed examples for the learning filter (only read on the first run, when guard.db has no samples)
[ -d "$SOURCE/samples" ] && cp -r "$SOURCE/samples" "$TARGET/"
install -m 600 "$SOURCE/config.json" "$TARGET/config.json"
[ -f "$SOURCE/guard.db" ] && cp "$SOURCE/guard.db" "$TARGET/"
python3 -m venv "$TARGET/venv"
"$TARGET/venv/bin/pip" install -q -r "$TARGET/requirements.txt"
chown -R "$RUN_USER:$RUN_USER" "$TARGET"

cat > /etc/systemd/system/$SERVICE.service <<UNIT
[Unit]
Description=Telegram guard bot
After=network-online.target
Wants=network-online.target

[Service]
User=$RUN_USER
WorkingDirectory=$TARGET
ExecStart=$TARGET/venv/bin/python $TARGET/guard.py
Restart=always
RestartSec=10
# Hardening: the bot can only write to its own folder
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$TARGET
PrivateTmp=true

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now "$SERVICE"
sleep 5
systemctl --no-pager status "$SERVICE" | head -n 5
echo "INSTALLED. Logs: journalctl -u $SERVICE -f"
