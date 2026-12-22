#!/usr/bin/env bash
# The portal keeps ONE API key per account and answers 401 api_key_revoked to any other key
# (a newer one was made elsewhere). The CLI must say so and point to copying the key, not to
# creating yet another one; a failed class start must log and notify that cause.
# shellcheck source=common.sh
source "$(dirname "$0")/common.sh"
REVOKED='{"error":"unauthorized","msg":"Unauthorized","description_code":"api_key_revoked","description":"API key revoked"}'
OTHER='{"error":"unauthorized","description_code":"token_expired"}'

echo "== 1 the message for a rejected key"
out=$(apikey_rejected "$REVOKED")
check "api_key_revoked: says a newer key was made" '[[ "$out" == "$APIKEY_REVOKED_MSG"* ]]'
check "api_key_revoked: copy first (apikey pull)" 'grep -q "isardvdi apikey pull" <<< "$out"'
check "api_key_revoked: warns that creating stops the other copies" 'grep -q "stops the copies on your other devices" <<< "$out"'
out=$(apikey_rejected "$OTHER")
check "other 401: the plain message" '[[ "$out" == "API key rejected (HTTP 401). Create a new one with: isardvdi apikey create --from-browser" ]]'
check "a body that isn't JSON: the plain message" '[[ "$(apikey_rejected "<html>401</html>")" == "API key rejected"* ]]'

echo "== 2 api_call with a revoked key (fake portal)"
mkdir -p "$T/bin401"
cat > "$T/bin401/curl" <<EOF
#!/usr/bin/env bash
printf '%s\n401' '$REVOKED'
EOF
chmod 755 "$T/bin401/curl"
using_apikey() { return 0; }
get_jwt() { tok '{"session_id":"api-key","exp":'$((now + 86400))'}'; }
( PATH="$T/bin401:$PATH"; api_call GET /api/v4/items/desktops ) >"$T/out" 2>&1; rc=$?
check "fails, with the revoked message, no retry message" '[[ $rc != 0 ]] && grep -qF "$APIKEY_REVOKED_MSG" "$T/out" && ! grep -q "retrying" "$T/out"'
check "the server text is not echoed" '! grep -q "Unauthorized" "$T/out"'

echo "== 3 what a failed class start logs and notifies"
out="$(apikey_rejected "$REVOKED")"
check "log line: the revoked sentence, one line" '[[ "$(sched_cause "$out")" == "$APIKEY_REVOKED_MSG" ]]'
check "notification: names the cause and apikey pull" '[[ "$(sched_hint "$out")" == *"no longer accepts the API key"*"apikey pull"* ]]'
key_msg=$'The API key is in the system keyring, which can\'t be read now (locked, or no\ndesktop session, e.g. over SSH). Unlock the keyring, or run this from your desktop session.'
check "keyring locked: logs the first line, not the tail" '[[ "$(sched_cause "$key_msg")" == "The API key is in the system keyring"* ]]'
check "keyring locked: notification says unlock it" '[[ "$(sched_hint "$key_msg")" == *"keyring"*"locked"* ]]'
check "network: says no connection" '[[ "$(sched_hint "HTTP 000 on GET /x: network error (curl exit 6)")" == "No connection to the portal." ]]'
check "anything else: points to schedule list" '[[ "$(sched_hint "something odd <b>x</b>")" == "See: isardvdi schedule list" ]]'
check "unknown output: logs the last line" '[[ "$(sched_cause $'"'"'a\nb\nlast'"'"')" == last ]]'

echo "== 4 portal under maintenance (it refuses every token)"
mkdir -p "$T/binmaint"
cat > "$T/binmaint/curl" <<'EOF2'
#!/usr/bin/env bash
case "$*" in
    *maintenance/status*) case "$*" in *Authorization*) echo "token sent to the status page" >&2 ;; esac
                          printf '{"enabled":true}' ;;
    *) printf '%s\n401' '{"error":"unauthorized","description_code":"unauthorized","description":"Error when decoding token"}' ;;
esac
EOF2
chmod 755 "$T/binmaint/curl"
( PATH="$T/binmaint:$PATH"; api_call GET /api/v4/items/desktops ) >"$T/out" 2>&1; rc=$?
check "maintenance: says so, exit 75 (try later), not a dead key" '[[ $rc == 75 ]] && grep -qF "$MAINTENANCE_MSG" "$T/out" && ! grep -q "API key rejected" "$T/out"'
check "maintenance: no token sent to the status page" '! grep -q "token sent" "$T/out"'
out=$'Waiting...\n'"$MAINTENANCE_MSG"
check "maintenance: the log keeps that line" '[[ "$(sched_cause "$out")" == "$MAINTENANCE_MSG" ]]'
check "maintenance: the push says start them later, not a new key" '[[ "$(sched_hint "$out")" == *"under maintenance"* && "$(sched_hint "$out")" != *apikey* ]]'

echo "== 5 no sign-in starts during maintenance (no API key, no valid token)"
# In a fresh shell: this script replaces get_jwt.
cat > "$T/nosignin.sh" <<EOF3
source "$REPO/bin/isardvdi"; set +e
HELPER="$T/helpers/sso_login.py"; using_apikey() { return 1; }; secret_exists() { return 1; }
secret_load() { return 1; }; secret_clear() { :; }
PATH="$T/binmaint:\$PATH"
( api_call GET /api/v4/items/desktops ); echo "RC=\$?"
( cmd_login ); echo "LOGIN=\$?"
EOF3
rm -f "$T/SSO_CALLED"
bash "$T/nosignin.sh" > "$T/out" 2>&1
check "a command: exit 75, says maintenance" 'grep -qx "RC=75" "$T/out" && grep -qF "$MAINTENANCE_MSG" "$T/out"'
check "login: exit 75" 'grep -qx "LOGIN=75" "$T/out"'
check "the sign-in helper never ran" '[[ ! -e "$T/SSO_CALLED" ]]'
check "404, 409 and no network don't ask the maintenance page" '! ( portal_in_maintenance() { return 0; }; maintenance_failure 404 || maintenance_failure 409 || maintenance_failure 000 )'

finish
