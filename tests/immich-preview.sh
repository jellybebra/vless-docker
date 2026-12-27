#!/usr/bin/env bash
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
(cd "$repo/immich-preview" && go test -v ./...)

image="$(docker build -q "$repo/immich-preview")"
container="$(docker run --rm -d --read-only -p 127.0.0.1::8080 "$image")"
trap 'docker stop "$container" >/dev/null' EXIT
base="http://$(docker port "$container" 8080/tcp)"

check_api() {
  local method="$1" path="$2" code="$3" filter="${4:-.}"
  shift 4 || true
  local response status_line body
  response="$(curl -sS -X "$method" "$@" -w '\n%{http_code} %{content_type}' "$base/api/$path")"
  status_line="${response##*$'\n'}"
  body="${response%$'\n'*}"
  if [[ "$status_line" != "$code application/json; charset=utf-8" && "$status_line" != "$code application/json" ]]; then
    printf 'Unexpected response for %s %s\n%s\n' "$method" "$path" "$response" >&2
    return 1
  fi
  jq -e "$filter" <<<"$body" >/dev/null || {
    printf 'JQ assertion failed for %s %s: %s\n%s\n' "$method" "$path" "$filter" "$body" >&2
    return 1
  }
}

# Wait until ready and inspect root HTML + headers.
headers="$(curl -fsS --retry 10 --retry-all-errors --retry-delay 1 -D - -o /dev/null "$base/")"
grep -qi '^content-security-policy:' <<<"$headers"
grep -qi '^x-content-type-options: nosniff' <<<"$headers"
grep -qi '^cache-control: no-store' <<<"$headers"
! grep -qi '^x-immich-preview:' <<<"$headers"
! grep -qi '^server:' <<<"$headers"
! grep -qi '^link:' <<<"$headers"

index="$(curl -fsS "$base/")"
[[ "$index" == *'/_app/immutable/'* ]]
[[ "$index" == "$(curl -fsS --compressed "$base/auth/login")" ]]
[[ "$index" == "$(curl -fsS "$base/photos")" ]]
[[ "$(curl -sS -o /dev/null -w '%{http_code}' -H 'Accept: text/html' "$base/share/nonexistent")" == 404 ]]
[[ "$(curl -sS -o /dev/null -w '%{http_code}' -H 'Accept: application/json' "$base/photos")" == 406 ]]
[[ "$(curl -sS -o /dev/null -w '%{http_code}' -H 'Accept: application/json' "$base/.csp.json")" == 406 ]]

# Standard Immich static & well-known files.
curl -fsS "$base/custom.css" >/dev/null
curl -fsS "$base/service-worker.js" >/dev/null
curl -fsS "$base/robots.txt" >/dev/null
curl -fsS "$base/manifest.json" | jq -e '.name == "Immich"' >/dev/null
curl -fsS "$base/.well-known/security.txt" | grep -q 'Immich'
curl -fsS "$base/.well-known/immich" | jq -e '.api.endpoint == "/api"' >/dev/null
[[ "$(curl -sS -o /dev/null -w '%{http_code}' "$base/.well-known/webauthn")" == 404 ]]

# Public Immich API endpoints match a real private Immich v4.0.1 server.
check_api GET server/ping 200 '.res == "pong"'
check_api GET server/version 200 '[.major,.minor,.patch,.featureLevel] == [4,0,1,5]'
check_api GET server/version-history 200 'length >= 1 and .[0].version == "4.0.1" and (.[0].id | length == 36)'
check_api GET server/config 200 '.isInitialized == true and .isOnboarded == true and .maintenanceMode == false and .loginPageMessage == "" and .trashDays == 30'
check_api GET server/features 200 '.passwordLogin == true and .oauth == false and .smartSearch == true and .search == true'
for path in public/config public/config/defaults; do
  check_api GET "$path" 200 '.passwordLogin.enabled == true and .passkey.enabled == true and .oauth.enabled == false and .server.loginPageMessage == ""'
done
check_api GET server/media-types 200 '(.image | index(".jpg")) != null and (.video | index(".mp4")) != null and (.sidecar | index(".xmp")) != null'
check_api GET admin/maintenance/status 200 '.active == false and .action == "end"'

# Verify correlation ID header on API responses.
api_headers="$(curl -fsS -D - -o /dev/null "$base/api/server/ping")"
grep -qiE '^x-correlation-id: [a-z0-9]{8}' <<<"$api_headers"

# Login flow: validation error on bad/empty body, 401 on invalid credentials, no demo/statusCode leaks.
check_api POST auth/login 400 '.message == "Validation failed" and (.errors | length == 2)' \
  -H 'Content-Type: application/json' -d '{}'
check_api POST auth/login 401 '.message == "Incorrect email or password" and (has("statusCode") | not)' \
  -H 'Content-Type: application/json' -d '{"email":"admin@example.com","password":"wrong-password"}'

# Setup / maintenance / OAuth / passkey / exchange public endpoints.
check_api POST auth/admin-sign-up 400 '.message == "Admin setup is not available"' \
  -H 'Content-Type: application/json' -d '{}'
check_api POST admin/database-backups/start-restore 400 '.message == "Admin setup is not available"' \
  -H 'Content-Type: application/json' -d '{}'
check_api POST admin/maintenance/login 400 '.message == "Not in maintenance mode"' \
  -H 'Content-Type: application/json' -d '{}'
check_api POST auth/exchange 401 '.message == "Invalid code"' \
  -H 'Content-Type: application/json' -d '{"code":"abc","codeVerifier":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}'
check_api POST oauth/authorize 400 '.message == "OAuth is not enabled"' \
  -H 'Content-Type: application/json' -d '{"redirectUri":"https://example.com/auth/login"}'
check_api POST oauth/callback 400 '.message == "OAuth is not enabled"' \
  -H 'Content-Type: application/json' -d '{"url":"https://example.com/auth/login?code=1"}'
check_api POST oauth/backchannel-logout 400 '.message | contains("OAuth is not enabled")' \
  -H 'Content-Type: application/x-www-form-urlencoded' -d 'logout_token=dummy'
[[ "$(curl -sS -o /dev/null -w '%{http_code}' "$base/api/oauth/mobile-redirect?code=1")" == 307 ]]
check_api POST passkeys/authentication/start 400 '.message == "Origin header is missing"'
check_api POST passkeys/authentication/start 200 '.rpId == "photos.example.com" and .userVerification == "required" and (.challenge | length >= 40)' \
  -H 'Origin: https://photos.example.com'
check_api POST passkeys/authentication/finish 401 '.message == "Invalid passkey"' \
  -H 'Origin: https://photos.example.com' -H 'Content-Type: application/json' -d '{"response":{"id":"cred","response":{}}}'

# Resumable upload options.
upload_headers="$(curl -sS -X OPTIONS -D - -o /dev/null "$base/api/uploads")"
grep -qi '^accept-patch: application/partial-upload' <<<"$upload_headers"
grep -qi '^upload-limit: min-size=1, max-age=259200' <<<"$upload_headers"

# Protected endpoints return exact Immich auth errors.
for path in users/me users/me/preferences config server/about server/storage server/statistics assets/11111111-1111-4111-8111-111111111111; do
  check_api GET "$path" 401 '.message == "Authentication required" and (has("statusCode") | not)'
done
check_api POST auth/validateToken 401 '.message == "Authentication required"'
check_api POST uploads 401 '.message == "Authentication required"'
check_api GET users/me 401 '.message == "Invalid API key"' -H 'x-api-key: invalid'
check_api GET users/me 401 '.message == "Invalid user token"' -H 'Authorization: Bearer invalid'
check_api POST auth/logout 403 '.message == "Cross-origin request blocked"' \
  -H 'Cookie: immich_access_token=invalid' -H 'Sec-Fetch-Site: cross-site'

# Unknown API endpoints & wrong methods match NestJS Express 404 format.
check_api GET unknown 404 '.message == "Cannot GET /api/unknown"'
check_api POST server/ping 404 '.message == "Cannot POST /api/server/ping"'

# Socket.IO HTTP polling matches Engine.IO websocket-only config.
check_api GET 'socket.io/?EIO=4&transport=polling' 400 '.code == 0 and .message == "Transport unknown"'

printf 'Immich mock checks passed\n'
