#!/usr/bin/env bash
# Installs the Microsoft Defender XDR MCP server on Ubuntu 22.04 or 24.04.
#
#   sudo bash install.sh prepare     packages, service user, Python and Entra ID certificate
#   sudo bash install.sh configure   configuration, service, nginx, Let's Encrypt and firewall
#
# Between the two phases, create the Entra ID apps (entra.sh or the Entra admin center).
set -euo pipefail

DIR=/opt/defender-mcp
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SITE=/etc/nginx/sites-available/defender-mcp
UNIT=/etc/systemd/system/defender-mcp.service
ANTHROPIC_RANGES=(160.79.104.0/21 153.61.208.0/20) # https://platform.claude.com/docs/en/api/ip-addresses

step() { printf '\n== %s\n' "$*"; }
fail() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

ask() { # ask VARIABLE "question" "regular expression" [optional]
    local name=$1 question=$2 pattern=$3 optional=${4:-} value
    while true; do
        read -r -p "$question: " value || fail "input interrupted."
        value="${value//[[:space:]]/}"
        if [[ -z $value && -n $optional ]] || [[ $value =~ $pattern ]]; then
            printf -v "$name" '%s' "$value"
            return
        fi
        echo "  Invalid value, try again."
    done
}

prepare() {
    [[ -f $SRC/server.py ]] || fail "server.py must be in the same folder as install.sh."

    step "Packages"
    apt-get update -q
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q \
        python3 python3-venv openssl ufw nginx certbot python3-certbot-nginx curl

    step "Service user and folders"
    id mcpsvc &>/dev/null || adduser --system --group --no-create-home mcpsvc
    mkdir -p "$DIR/certs" "$DIR/logs"
    chown mcpsvc:mcpsvc "$DIR/logs"
    chmod 750 "$DIR/logs"

    step "Python environment"
    [[ -x $DIR/.venv/bin/pip ]] || python3 -m venv "$DIR/.venv"
    "$DIR/.venv/bin/pip" install -q --disable-pip-version-check \
        "mcp==2.3.0" "msal==1.39.0" "httpx==0.29.0" \
        "python-dotenv==1.2.4" "cryptography==50.0.2" "PyJWT==2.15.1"
    install -m 644 "$SRC/server.py" "$DIR/server.py"

    step "Entra ID certificate"
    if [[ -f $DIR/certs/defender-mcp.key ]]; then
        echo "Already present: reusing it."
    else
        (umask 077 && openssl req -x509 -newkey rsa:3072 -sha256 -days 365 -nodes \
            -keyout "$DIR/certs/defender-mcp.key" -out "$DIR/certs/defender-mcp.crt" \
            -subj "/CN=defender-mcp" 2>/dev/null)
    fi
    chown root:mcpsvc "$DIR/certs/defender-mcp.key"
    chmod 640 "$DIR/certs/defender-mcp.key"
    chmod 644 "$DIR/certs/defender-mcp.crt"

    step "Phase 1 complete"
    echo "Upload this public certificate to Entra ID ($DIR/certs/defender-mcp.crt):"
    echo
    cat "$DIR/certs/defender-mcp.crt"
    echo
    echo "Then run: sudo bash install.sh configure"
}

write_configuration() {
    if [[ -f $DIR/.env ]]; then
        read -r -p "A configuration already exists. Reuse it? [Y/n]: " answer || true
        [[ ${answer:-y} =~ ^[yY] ]] && return
    fi
    local guid='^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$'
    local fqdn tenant server claude users devices
    ask fqdn "Public server name (e.g. mcp.contoso.com)" '^[a-z0-9-]+(\.[a-z0-9-]+)+$'
    ask tenant "Directory (tenant) ID" "$guid"
    ask server "Client ID of the Defender MCP Server app" "$guid"
    ask claude "Client ID of the Defender MCP - Claude app" "$guid"
    ask users "Object IDs of allowed users, comma-separated" '^[0-9a-fA-F-]{36}(,[0-9a-fA-F-]{36})*$'
    echo "Devices Claude can isolate: comma-separated names. Press Enter for none (read-only)."
    ask devices "Isolatable devices" '^(\*|[A-Za-z0-9_.-]+(,[A-Za-z0-9_.-]+)*)$' optional
    cat > "$DIR/.env" <<ENV
MCP_URL=https://$fqdn/mcp
TENANT_ID=$tenant
SERVER_APP_ID=$server
CLAUDE_APP_ID=$claude
ALLOWED_USER_IDS=$users
ALLOWED_DEVICES=$devices
PROTECTED_DEVICES=$(hostname -s)
ENV
}

configure() {
    [[ -x $DIR/.venv/bin/python && -f $DIR/certs/defender-mcp.key ]] \
        || fail "run this first: sudo bash install.sh prepare"

    step "Configuration"
    write_configuration
    chown root:mcpsvc "$DIR/.env"
    chmod 640 "$DIR/.env"
    local fqdn email
    fqdn=$(sed -n 's#^MCP_URL=https://\([^/]*\)/mcp$#\1#p' "$DIR/.env")
    [[ -n $fqdn ]] || fail "invalid MCP_URL in $DIR/.env"
    getent ahostsv4 "$fqdn" >/dev/null || fail "$fqdn has no DNS A record."
    ask email "Email address for Let's Encrypt" '^[^@]+@[^@]+\.[^@]+$'

    step "Checking Entra ID permissions"
    local attempt
    for attempt in 1 2 3 4 5 6 7 8 9 10; do
        runuser -u mcpsvc -- "$DIR/.venv/bin/python" "$DIR/server.py" --check && break
        [[ $attempt -lt 10 ]] || fail "fix the errors above and run the configure phase again."
        echo "Permissions can take a few minutes to apply. Retrying in 30 seconds ($attempt of 10)..."
        sleep 30
    done

    step "Service"
    cat > "$UNIT" <<'UNITFILE'
[Unit]
Description=MCP server for Microsoft Defender XDR
After=network-online.target
Wants=network-online.target

[Service]
User=mcpsvc
Group=mcpsvc
WorkingDirectory=/opt/defender-mcp
ExecStart=/opt/defender-mcp/.venv/bin/python /opt/defender-mcp/server.py
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/opt/defender-mcp/logs

[Install]
WantedBy=multi-user.target
UNITFILE
    systemctl daemon-reload
    systemctl enable defender-mcp
    systemctl restart defender-mcp

    step "Firewall"
    local port range
    for port in $(sshd -T 2>/dev/null | awk '$1 == "port" {print $2}'); do
        ufw allow "$port/tcp" # the SSH port in use, so you don't lock yourself out
    done
    ufw allow OpenSSH
    ufw allow 80/tcp
    for range in "${ANTHROPIC_RANGES[@]}"; do
        ufw allow proto tcp from "$range" to any port 443
    done
    ufw --force enable

    step "nginx and Let's Encrypt"
    cat > "$SITE" <<NGINX
server {
    listen 80;
    server_name $fqdn;
    server_tokens off;

    location = /mcp {
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_buffering off;
        proxy_read_timeout 300s;
    }

    location = /.well-known/oauth-protected-resource/mcp {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host \$host;
    }

    location / {
        return 404;
    }
}
NGINX
    ln -sf "$SITE" /etc/nginx/sites-enabled/defender-mcp
    rm -f /etc/nginx/sites-enabled/default
    nginx -t
    systemctl enable nginx
    systemctl restart nginx
    certbot --nginx --non-interactive --agree-tos -m "$email" --redirect \
        --keep-until-expiring -d "$fqdn"

    step "Final check"
    local code
    code=$(curl -s -o /dev/null -w '%{http_code}' --retry 10 --retry-delay 2 --retry-all-errors \
        --resolve "$fqdn:443:127.0.0.1" "https://$fqdn/mcp" || true)
    [[ $code == 401 ]] || fail "got $code instead of 401. Check: journalctl -u defender-mcp -n 50"
    echo "Response 401: the server is running and rejects requests without a valid sign-in."
    echo
    echo "URL to add in Claude: https://$fqdn/mcp"
}

[[ $EUID -eq 0 ]] || fail "run the script with sudo."
case ${1:-} in
    prepare) prepare ;;
    configure) configure ;;
    *) fail "usage: sudo bash install.sh prepare | configure" ;;
esac
