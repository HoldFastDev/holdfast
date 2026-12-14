#!/usr/bin/env bash
# Sets up the public challenge on a fresh Ubuntu 24.04 server (x86 or Arm), behind HTTPS.
#
#   sudo bash install.sh <domain> <pay address>
#
# <domain> must already point at this server (an A record), with ports 80 and 443 open to the
# internet. <pay address> is the one address the agent may pay.
#
# What it does: installs Node 24 (NodeSource's signed apt repository) and Caddy (Ubuntu's), builds
# Holdfast into /opt/holdfast as an unprivileged user, creates the agent's key, rules and secrets in
# /var/lib/holdfast-challenge, and runs the challenge as a locked-down systemd service. Caddy is the
# only thing listening publicly; the owner dashboard stays on 127.0.0.1:8787.
#
# Run it again to update to the latest code: the key and history are kept.
set -euo pipefail

DOMAIN="${1:-}"
PAY="${2:-}"
REPO="https://github.com/HoldFastDev/holdfast.git"
APP=/opt/holdfast
RUN=/var/lib/holdfast-challenge
SVC_USER=holdfast

die() { echo "error: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "run it with sudo"
[[ $DOMAIN =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ && $DOMAIN == *.* ]] || die "usage: sudo bash install.sh <domain> <pay address>"
[[ $PAY =~ ^0x[0-9a-fA-F]{40}$ ]] || die "the pay address must be a 0x address (40 hex characters)"
cd /

echo "== System packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get upgrade -yq
apt-get install -yq ca-certificates curl gnupg git caddy unattended-upgrades

if ! command -v node >/dev/null || [[ $(node -p 'process.versions.node.split(".")[0]') -lt 24 ]]; then
  echo "== Node 24"
  install -d -m 0755 /etc/apt/keyrings
  curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor --yes -o /etc/apt/keyrings/nodesource.gpg
  echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_24.x nodistro main" >/etc/apt/sources.list.d/nodesource.list
  apt-get update -q
  apt-get install -yq nodejs
fi

# The smallest free servers have 1 GB of memory; building needs a little more.
if [[ $(awk '/MemTotal/ {print $2}' /proc/meminfo) -lt 2000000 && ! -e /swapfile ]]; then
  echo "== Swap (2 GB)"
  fallocate -l 2G /swapfile
  chmod 600 /swapfile
  mkswap /swapfile >/dev/null
  swapon /swapfile
  echo '/swapfile none swap sw 0 0' >>/etc/fstab
fi

echo "== Holdfast"
id "$SVC_USER" >/dev/null 2>&1 || useradd --system --home-dir "$RUN" --shell /usr/sbin/nologin "$SVC_USER"
install -d -o "$SVC_USER" -g "$SVC_USER" -m 0700 "$RUN"
install -d -o "$SVC_USER" -g "$SVC_USER" -m 0755 "$APP"
as_app() { sudo -u "$SVC_USER" -H env HOME="$RUN" npm_config_update_notifier=false "$@"; }
if [[ -d $APP/.git ]]; then
  as_app git -C "$APP" pull --ff-only -q
else
  as_app git clone -q "$REPO" "$APP"
fi
(cd "$APP" && as_app npm ci --no-audit --no-fund --loglevel=error && as_app npm run build --silent)

if [[ ! -e $RUN/.env ]]; then
  echo "== The agent's key, rules and secrets"
  (cd "$RUN" && as_app node "$APP/challenge/setup.mjs" --pay "$PAY" --dir "$RUN")
  # Caddy puts the visitor's address in X-Real-IP and replaces whatever the visitor sent.
  echo "CHALLENGE_IP_HEADER=x-real-ip" | as_app tee -a "$RUN/.env" >/dev/null
fi

echo "== Service"
install -m 0644 "$APP/challenge/deploy/holdfast-challenge.service" /etc/systemd/system/holdfast-challenge.service
systemctl daemon-reload
systemctl enable -q holdfast-challenge
systemctl restart holdfast-challenge

echo "== HTTPS"
sed "s/{\$DOMAIN}/$DOMAIN/" "$APP/challenge/deploy/Caddyfile" >/etc/caddy/Caddyfile
caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null
systemctl reload-or-restart caddy

# Oracle's Ubuntu images reject everything but SSH in iptables, on top of the cloud firewall.
if iptables -S INPUT 2>/dev/null | grep -q -- '-j REJECT'; then
  for port in 80 443; do
    iptables -C INPUT -p tcp --dport "$port" -m state --state NEW -j ACCEPT 2>/dev/null ||
      iptables -I INPUT "$(iptables -L INPUT --line-numbers | awk '/REJECT/ {print $1; exit}')" -p tcp --dport "$port" -m state --state NEW -j ACCEPT
  done
  command -v netfilter-persistent >/dev/null && netfilter-persistent save >/dev/null 2>&1 || true
fi

sleep 3
systemctl is-active -q holdfast-challenge || { journalctl -u holdfast-challenge -n 30 --no-pager; die "the challenge didn't start"; }
cat <<EOF

Done. In a minute or two, once the certificate is issued:  https://$DOMAIN

  Logs:       sudo journalctl -u holdfast-challenge -f
  Dashboard:  from your computer, ssh -L 8787:127.0.0.1:8787 <this server>, then http://localhost:8787
  Update:     sudo bash $APP/challenge/deploy/install.sh $DOMAIN $PAY
EOF
