# Claude MCP Server Triage

An MCP server that lets **Claude** read and analyze **Microsoft Defender XDR** incidents.
It runs on Ubuntu, is published over HTTPS with Let's Encrypt and is protected by **Microsoft Entra ID**.

![Architecture](docs/architecture.png)

## What it does

| Tool | Description | Permission |
|---|---|---|
| `list_incidents` | Lists recent incidents, filtered by days and severity | `SecurityIncident.Read.All` |
| `get_incident` | Reads an incident with its alerts and evidence | `SecurityIncident.Read.All` |
| `run_hunting_query` | Runs Advanced Hunting KQL queries (up to 30 days, 100 rows) | `ThreatHunting.Read.All` |
| `isolate_device` / `release_device` | Optional: isolate or release an allowed device | `Machine.Read.All`, `Machine.Isolate` |

The server contains no AI logic: Claude chooses the tools, writes the queries and interprets the results.
The server decides **what** Claude is allowed to do:

- it accepts only Entra ID tokens issued for this server, through the Claude app, for the users listed in `ALLOWED_USER_IDS`;
- it signs in to Microsoft Graph with a certificate, never with a secret;
- it is read-only, except for the devices listed in `ALLOWED_DEVICES` (devices in `PROTECTED_DEVICES` are never isolated);
- it logs every request to `/opt/defender-mcp/logs/audit.log`;
- it rejects KQL queries that reach external addresses.

## Prerequisites

**Microsoft**
- Microsoft Defender XDR (for example Microsoft 365 E5, E5 Security or Business Premium).
- Defender for Endpoint **Plan 2** for endpoint Advanced Hunting data.
- Global Administrator or Privileged Role Administrator to create the apps and grant admin consent.
- A public domain **verified in Entra ID**.

**Claude**
- Custom connectors are available on Free (one connector only), Pro, Max, Ultra, Team and Enterprise.
  On Team and Enterprise an Owner adds them.

**Infrastructure**
- Ubuntu 22.04 or 24.04, 1 vCPU, 2 GB RAM, static public IP.
- A DNS A record (no AAAA record).
- Port 80 open for Let's Encrypt; port 443 open only to the
  [Anthropic IP ranges](https://platform.claude.com/docs/en/api/ip-addresses) (`160.79.104.0/21`, `153.61.208.0/20`).

## Installation

```bash
# 1. On the VM
git clone https://github.com/Gaudium1991/Claude-MCP-Server-Triage.git
cd Claude-MCP-Server-Triage/server
sudo bash install.sh prepare      # packages, mcpsvc user, Python, certificate

# 2. In Azure Cloud Shell (Bash), after uploading entra.sh and defender-mcp.crt
bash entra.sh create mcp.contoso.com defender-mcp.crt              # read-only
bash entra.sh create mcp.contoso.com defender-mcp.crt --isolation  # with device isolation

# 3. Back on the VM
sudo bash install.sh configure    # .env, service, firewall, nginx, Let's Encrypt
```

The final check must return **401 Unauthorized**: the server is running and rejects requests without a token.

In Claude: **Customize > Connectors > Add custom connector**, URL `https://mcp.contoso.com/mcp`,
OAuth with **Your own OAuth client**, using the client ID and secret of the *Defender MCP - Claude* app.

You can also create the two apps manually in the Entra admin center:

| App | Settings |
|---|---|
| **Defender MCP Server** | Upload `defender-mcp.crt`; application permissions `SecurityIncident.Read.All` and `ThreatHunting.Read.All` with admin consent; `requestedAccessTokenVersion: 2` in the manifest; Application ID URI `https://mcp.contoso.com/mcp`; scope `Incidents.Read` (Admins only) |
| **Defender MCP - Claude** | Web redirect URI `https://claude.ai/api/mcp/auth_callback`; a client secret; delegated permissions `Incidents.Read` plus Microsoft Graph `openid`, `profile`, `offline_access`, with admin consent |

## Configuration

`/opt/defender-mcp/.env` is created by `install.sh` and **must never be published**.

| Variable | Meaning |
|---|---|
| `MCP_URL` | Public URL; must match the Application ID URI of the server app exactly |
| `TENANT_ID` | Directory (tenant) ID |
| `SERVER_APP_ID` | Client ID of the *Defender MCP Server* app |
| `CLAUDE_APP_ID` | Client ID of the *Defender MCP - Claude* app |
| `ALLOWED_USER_IDS` | Object IDs of allowed users, comma-separated |
| `ALLOWED_DEVICES` | Isolatable devices; empty = read-only, `*` = all (lab only) |
| `PROTECTED_DEVICES` | Devices that are never isolated, such as domain controllers and the server VM |

Check the configuration:

```bash
sudo -u mcpsvc /opt/defender-mcp/.venv/bin/python /opt/defender-mcp/server.py --check
sudo systemctl restart defender-mcp
```

## Uninstall

1. Release any isolated devices and remove the connector from Claude.
2. On the VM: `sudo bash server/uninstall.sh`
3. In Cloud Shell: `bash entra.sh delete` (permanently deletes both apps).
4. Remove the DNS record and the inbound firewall or NSG rules.

## Troubleshooting

| Problem | What to check |
|---|---|
| `AADSTS9010010` | The Application ID URI does not exactly match the connector URL |
| `AADSTS7000215` | The Secret ID was entered instead of the secret Value |
| `AADSTS50011` | The Claude app redirect URI is wrong or not of type Web |
| Sign-in works but Claude reports an error | `sudo journalctl -u defender-mcp -n 50` shows why the token was rejected |
| Claude cannot reach the server | A record, port 443 rule and Anthropic IP ranges |
| `502 Bad Gateway` | The service is stopped: `sudo systemctl status defender-mcp` |

## Data and privacy

Everything Claude reads (alert titles, users, devices, IP addresses, command lines) is sent to Anthropic.
On Team and Enterprise plans, data is not used for model training; on Free, Pro and Max check
**Settings > Privacy**. In production, involve your DPO and legal team before you start.
Current terms: [Anthropic Privacy Center](https://privacy.claude.com/).

## Disclaimer

This project is intended for labs and demonstrations and is provided without warranty.
Test it in your own tenant before any production use.

## License

[MIT](LICENSE) © 2026 Guido Imperatore
