#!/usr/bin/env bash
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
cd "$work"
export XUI_USERNAME=test XUI_PASSWORD=test XUI_WEBPATH=panel SELF_SNI_DOMAIN=vpn.example.com
source "$repo/entrypoint.sh"

# An explicit IP also works when the installer cannot resolve the REALITY name.
export VLESS_PUBLIC_IP=192.0.2.10
[[ "$(subscription_ip)" == 192.0.2.10 ]]
[[ "$(VLESS_PUBLIC_IP='' SELF_SNI_DOMAIN=2001:db8::1 subscription_ip)" == 2001:db8::1 ]]
[[ "$(VLESS_PUBLIC_IP='' SELF_SNI_DOMAIN=192.0.2.20 subscription_ip)" == 192.0.2.20 ]]
if VLESS_PUBLIC_IP='192.0.2.10:443' subscription_ip 2>/dev/null; then exit 1; fi

api_get() { printf '%s\n' '{"success":true,"obj":[]}'; }
panel_get_new_x25519() { printf '%s\n' '{"success":true,"obj":{"privateKey":"sample","publicKey":"sample"}}'; }
api_post() {
  printf '%s\n' "$@" > request
  printf '%s\n' '{"success":true}'
}
ensure_default_inbound
grep -Fxq 'shareAddrStrategy=custom' request
grep -Fxq 'shareAddr=192.0.2.10' request
sed -n 's/^streamSettings=//p' request | jq -e '.realitySettings.serverNames == ["vpn.example.com"]' >/dev/null

# Existing clients keep their credentials and previously selected address.
api_get() { printf '%s\n' '{"success":true,"obj":[{"protocol":"vless","port":443}]}'; }
rm request
ensure_default_inbound
[[ ! -e request ]]
