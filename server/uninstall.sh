#!/usr/bin/env bash
# Removes the Microsoft Defender XDR MCP server from the Ubuntu machine.
# The Entra ID apps and the Claude connector are removed separately.
#
#   sudo bash uninstall.sh
set -uo pipefail

DIR=/opt/defender-mcp
ANTHROPIC_RANGES=(160.79.104.0/21 153.61.208.0/20)

step() { printf '\n== %s\n' "$*"; }
confirm() { local r; read -r -p "$1 [y/N]: " r || true; [[ ${r:-n} =~ ^[yY] ]]; }

[[ $EUID -eq 0 ]] || { echo "Run the script with sudo." >&2; exit 1; }

FQDN=$(sed -n 's#^MCP_URL=https://\([^/]*\)/mcp$#\1#p' "$DIR/.env" 2>/dev/null)
echo "About to remove: defender-mcp service, folder $DIR, user mcpsvc,"
echo "nginx site, Let's Encrypt certificate for ${FQDN:-(name not found)} and firewall rules."
echo "If any device is still isolated, release it before continuing."
confirm "Continue?" || { echo "No changes made."; exit 0; }

if [[ -s $DIR/logs/audit.log ]] && confirm "Keep a copy of the audit log in /root?"; then
    copy="/root/defender-mcp-audit-$(date +%Y%m%d-%H%M%S).log"
    install -m 600 "$DIR/logs/audit.log" "$copy" || { echo "Copy failed: stopping."; exit 1; }
    echo "Saved to $copy"
fi

step "Service"
systemctl disable --now defender-mcp 2>/dev/null
rm -f /etc/systemd/system/defender-mcp.service
systemctl daemon-reload

step "nginx and Let's Encrypt"
rm -f /etc/nginx/sites-enabled/defender-mcp /etc/nginx/sites-available/defender-mcp
if [[ -n $FQDN && -d /etc/letsencrypt/live/$FQDN ]]; then
    certbot delete --non-interactive --cert-name "$FQDN"
fi
systemctl reload nginx 2>/dev/null

step "Firewall"
for range in "${ANTHROPIC_RANGES[@]}"; do
    ufw delete allow proto tcp from "$range" to any port 443
done
OTHER_SITES=$(ls -A /etc/nginx/sites-enabled 2>/dev/null)
if [[ -z $OTHER_SITES ]]; then
    ufw delete allow 80/tcp
else
    echo "Leaving port 80 open: nginx hosts other sites ($OTHER_SITES)."
fi

step "Files and user"
rm -rf "$DIR"
if id mcpsvc &>/dev/null; then userdel -r mcpsvc 2>/dev/null; fi
if getent group mcpsvc >/dev/null; then groupdel mcpsvc; fi

if [[ -z $OTHER_SITES ]] && confirm "Also remove nginx and certbot?"; then
    DEBIAN_FRONTEND=noninteractive apt-get purge -y -q nginx nginx-common certbot python3-certbot-nginx
    DEBIAN_FRONTEND=noninteractive apt-get autoremove -y -q
fi

step "Verification"
leftovers=0
for path in "$DIR" /etc/systemd/system/defender-mcp.service \
    /etc/nginx/sites-available/defender-mcp /etc/nginx/sites-enabled/defender-mcp \
    ${FQDN:+"/etc/letsencrypt/live/$FQDN"}; do
    if [[ -e $path || -L $path ]]; then echo "Still present: $path"; leftovers=1; fi
done
if id mcpsvc &>/dev/null; then echo "Still present: user mcpsvc"; leftovers=1; fi
[[ $leftovers -eq 0 ]] || exit 1

echo "Ubuntu machine cleaned up. SSH and the firewall remain active."
echo "Still to remove: Claude connector, Entra ID apps, DNS record and inbound rules for ports 80 and 443."
