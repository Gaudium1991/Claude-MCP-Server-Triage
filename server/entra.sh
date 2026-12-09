#!/usr/bin/env bash
# Creates or deletes the two Entra ID apps used by the MCP server.
# Run it in Azure Cloud Shell (Bash) with a Global Administrator account.
#
#   bash entra.sh create mcp.contoso.com defender-mcp.crt               read-only
#   bash entra.sh create mcp.contoso.com defender-mcp.crt --isolation   also device isolation
#   bash entra.sh delete
set -euo pipefail

GRAPH=https://graph.microsoft.com/v1.0
APP_SERVER="Defender MCP Server"
APP_CLAUDE="Defender MCP - Claude"
GRAPH_APPID=00000003-0000-0000-c000-000000000000
MDE_APPID=fc780465-2017-40d4-a0c5-307022471b92 # WindowsDefenderATP

fail() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }
get() { az rest --method get --url "$1" --output json; }
send() { # send method url json
    az rest --method "$1" --url "$2" --headers "Content-Type=application/json" --body "$3" --output json
}
retry() { # newly created objects can take a few seconds to propagate
    local n
    for n in 1 2 3 4 5 6; do
        "$@" && return 0
        echo "  Waiting for propagation ($n of 6)..." >&2
        sleep 10
    done
    fail "operation failed. To start over: bash entra.sh delete"
}
find_app() { az ad app list --filter "displayName eq '$1'" --output json; }
sp_of() { get "$GRAPH/servicePrincipals(appId='$1')"; }

create() {
    local fqdn=${1:-} cert=${2:-} isolation=${3:-}
    [[ $fqdn =~ ^[a-z0-9-]+(\.[a-z0-9-]+)+$ && -f $cert ]] \
        || fail "usage: bash entra.sh create mcp.contoso.com defender-mcp.crt [--isolation]"
    [[ -z $isolation || $isolation == --isolation ]] || fail "unknown option: $isolation"
    grep -q "PRIVATE KEY" "$cert" && fail "this file contains the private key: use the .crt file."

    local url="https://$fqdn/mcp" domain=$fqdn verified name
    verified=$(get "$GRAPH/domains" | jq -r '.value[] | select(.isVerified) | .id')
    until grep -qxF "$domain" <<<"$verified"; do
        [[ $domain == *.*.* ]] || fail "the domain of $fqdn is not verified in this tenant."
        domain=${domain#*.}
    done
    for name in "$APP_SERVER" "$APP_CLAUDE"; do
        [[ $(find_app "$name" | jq length) == 0 ]] || fail "the app '$name' already exists."
    done

    local tenant user graph_sp roles access
    tenant=$(az account show --query tenantId --output tsv)
    user=$(az ad signed-in-user show --query id --output tsv)
    graph_sp=$(sp_of "$GRAPH_APPID")
    # roles: [{resourceId, appId, id}]
    roles=$(jq -c '. as $sp | [$sp.appRoles[]
        | select(.value == "SecurityIncident.Read.All" or .value == "ThreatHunting.Read.All")
        | {resourceId: $sp.id, appId: $sp.appId, id}]' <<<"$graph_sp")
    [[ $(jq length <<<"$roles") == 2 ]] || fail "Microsoft Graph permissions not found."
    if [[ -n $isolation ]]; then
        roles=$(sp_of "$MDE_APPID" | jq -c --argjson before "$roles" '. as $sp | $before + [$sp.appRoles[]
            | select(.value == "Machine.Read.All" or .value == "Machine.Isolate")
            | {resourceId: $sp.id, appId: $sp.appId, id}]')
        [[ $(jq length <<<"$roles") == 4 ]] || fail "WindowsDefenderATP permissions not found."
    fi
    access=$(jq -c 'group_by(.appId) | map({resourceAppId: .[0].appId,
        resourceAccess: map({id, type: "Role"})})' <<<"$roles")

    echo "== App $APP_SERVER"
    local scope key body app id_server appid_server sp_server
    scope=$(cat /proc/sys/kernel/random/uuid)
    key=$(openssl x509 -in "$cert" -outform der | base64 -w0)
    body=$(jq -nc --arg name "$APP_SERVER" --arg scope "$scope" --arg key "$key" \
        --argjson access "$access" '{
        displayName: $name, signInAudience: "AzureADMyOrg", requiredResourceAccess: $access,
        keyCredentials: [{type: "AsymmetricX509Cert", usage: "Verify", key: $key, displayName: "CN=defender-mcp"}],
        api: {requestedAccessTokenVersion: 2, oauth2PermissionScopes: [{id: $scope, value: "Incidents.Read",
            type: "Admin", isEnabled: true, adminConsentDisplayName: "Read incidents",
            adminConsentDescription: "Read Microsoft Defender XDR incidents"}]}}')
    app=$(send post "$GRAPH/applications" "$body")
    id_server=$(jq -r .id <<<"$app")
    appid_server=$(jq -r .appId <<<"$app")
    retry send patch "$GRAPH/applications/$id_server" "$(jq -nc --arg u "$url" '{identifierUris: [$u]}')"
    sp_server=$(retry send post "$GRAPH/servicePrincipals" "{\"appId\":\"$appid_server\"}" | jq -r .id)

    echo "== Granting admin consent"
    local role
    while read -r role; do
        retry send post "$GRAPH/servicePrincipals/$sp_server/appRoleAssignments" "$role" >/dev/null
    done < <(jq -c --arg sp "$sp_server" '.[] | {principalId: $sp, resourceId, appRoleId: .id}' <<<"$roles")

    echo "== App $APP_CLAUDE"
    local id_claude appid_claude sp_claude secret
    body=$(jq -nc --arg name "$APP_CLAUDE" --arg api "$appid_server" --arg scope "$scope" '{
        displayName: $name, signInAudience: "AzureADMyOrg",
        web: {redirectUris: ["https://claude.ai/api/mcp/auth_callback"]},
        requiredResourceAccess: [{resourceAppId: $api, resourceAccess: [{id: $scope, type: "Scope"}]}]}')
    app=$(send post "$GRAPH/applications" "$body")
    id_claude=$(jq -r .id <<<"$app")
    appid_claude=$(jq -r .appId <<<"$app")
    sp_claude=$(retry send post "$GRAPH/servicePrincipals" "{\"appId\":\"$appid_claude\"}" | jq -r .id)
    retry send post "$GRAPH/oauth2PermissionGrants" "$(jq -nc --arg c "$sp_claude" --arg r "$sp_server" \
        '{clientId: $c, consentType: "AllPrincipals", resourceId: $r, scope: "Incidents.Read"}')" >/dev/null
    retry send post "$GRAPH/oauth2PermissionGrants" "$(jq -nc --arg c "$sp_claude" \
        --arg r "$(jq -r .id <<<"$graph_sp")" \
        '{clientId: $c, consentType: "AllPrincipals", resourceId: $r, scope: "openid profile offline_access"}')" >/dev/null
    secret=$(retry send post "$GRAPH/applications/$id_claude/addPassword" "$(jq -nc \
        --arg end "$(date -u -d '+180 days' +%Y-%m-%dT%H:%M:%SZ)" \
        '{passwordCredential: {displayName: "Claude", endDateTime: $end}}')" | jq -r .secretText)

    cat <<END

== Values for "sudo bash install.sh configure"
Public server name:            $fqdn
Directory (tenant) ID:         $tenant
Client ID Defender MCP Server: $appid_server
Client ID Defender MCP Claude: $appid_claude
Object ID of your user:        $user

== Values for the Claude connector
URL:           $url
Client ID:     $appid_claude
Client secret: $secret

The secret is shown only now and expires in 180 days. Never publish it.
END
}

delete() {
    local app name answer list
    list=$(for name in "$APP_SERVER" "$APP_CLAUDE"; do
        find_app "$name" | jq -c '.[] | {id, appId, displayName}'
    done)
    [[ -n $list ]] || { echo "No apps to delete."; return; }
    echo "These apps will be permanently deleted and cannot be restored:"
    jq -r '"  \(.displayName)  \(.appId)"' <<<"$list"
    read -r -p 'Type DELETE to confirm: ' answer || true
    [[ ${answer:-} == DELETE ]] || { echo "No changes made."; return; }
    for app in $(jq -r .id <<<"$list"); do
        az rest --method delete --url "$GRAPH/applications/$app"
        retry az rest --method delete --url "$GRAPH/directory/deletedItems/$app"
    done
    echo "Apps deleted."
}

case ${1:-} in
    create) shift; create "$@" ;;
    delete) delete ;;
    *) fail "usage: bash entra.sh create FQDN CERTIFICATE [--isolation] | delete" ;;
esac
