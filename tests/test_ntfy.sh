#!/usr/bin/env bash
# Phone pushes through ntfy (ntfy_push): what reaches curl, what is refused, and that the topic and
# token (secrets) never appear on curl's command line, which other users can read.
# shellcheck source=common.sh
source "$(dirname "$0")/common.sh"
mkdir -p "$T/binN"
# The fake curl writes its argv, the -K config it was given (a /dev/fd path) and its stdin.
cat > "$T/binN/curl" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$@" > "$T/curl-args"
k=""; prev=""
for a in "\$@"; do [[ "\$prev" == -K ]] && k="\$a"; prev="\$a"; done
[[ -n "\$k" ]] && cat "\$k" > "$T/curl-conf"
cat > "$T/curl-body"
exit \${FAKE_CURL_RC:-0}
EOF
chmod 755 "$T/binN/curl"
TOPIC=jordipc-isardvdi-secrettopic123
push() { rm -f "$T/curl-args" "$T/curl-conf" "$T/curl-body"; ( PATH="$T/binN:$PATH"; ntfy_push "$@" ) >"$T/out" 2>&1; rc=$?; }
conf() { printf '%s\n' "$@" > "$NTFY_FILE"; chmod 600 "$NTFY_FILE"; }

echo "== 1 no config: nothing sent"
rm -f "$NTFY_FILE"
push "IsardVDI: aso" "FAILED"
check "no file: no curl, no error" '[[ $rc == 0 && ! -e "$T/curl-args" && ! -s "$T/out" ]]'

echo "== 2 a push"
conf "NTFY_URL=https://ntfy.sh/$TOPIC"
push "IsardVDI: aso" "FAILED to start the desktops. No connection to the portal." high
check "sent: body, title, priority" '[[ $rc == 0 && "$(cat "$T/curl-body")" == "FAILED to start the desktops. No connection to the portal." ]] && grep -qx "Title: IsardVDI: aso" "$T/curl-args" && grep -qx "Priority: high" "$T/curl-args"'
check "the URL comes through the config descriptor" 'grep -qx "url = \"https://ntfy.sh/$TOPIC\"" "$T/curl-conf"'
check "the topic is not on the command line" '! grep -q "$TOPIC" "$T/curl-args"'
check "https only, no redirects followed, fails on HTTP errors" 'grep -qx -- "=https" "$T/curl-args" && ! grep -qx -- "-L" "$T/curl-args" && grep -qx -- "--fail" "$T/curl-args"'
conf "NTFY_URL='https://ntfy.sh/$TOPIC'" "NTFY_TOKEN=tk_abc123DEF"
push "IsardVDI: aso" "x"
check "quotes stripped; the token goes in the config, not argv" 'grep -qx "header = \"Authorization: Bearer tk_abc123DEF\"" "$T/curl-conf" && ! grep -q tk_abc "$T/curl-args"'
conf "NTFY_URL=http://localhost:8080/$TOPIC"
push "t" "x"
check "plain http on localhost only" '[[ $rc == 0 ]] && grep -qx -- "=http" "$T/curl-args"'

echo "== 3 refused settings"
for bad in "http://ntfy.sh/$TOPIC" "https://ntfy.sh/" "https://ntfy.sh/a/b" "https://evil.example/x\"; -o /tmp/x" "ftp://ntfy.sh/t" "https://ntfy.sh/$TOPIC?x=1"; do
    conf "NTFY_URL=$bad"
    push "t" "x"
    check "NTFY_URL $bad: not sent, said why" '[[ $rc == 0 && ! -e "$T/curl-args" ]] && grep -q "must be https" "$T/out"'
done
conf "NTFY_URL=https://ntfy.sh/$TOPIC" 'NTFY_TOKEN=abc"; url = "https://evil'
push "t" "x"
check "a bad token: not sent" '[[ ! -e "$T/curl-args" ]] && grep -q "not an ntfy token" "$T/out"'

echo "== 4 never fails the caller"
conf "NTFY_URL=https://ntfy.sh/$TOPIC"
rm -f "$T/curl-args"; ( PATH="$T/binN:$PATH"; FAKE_CURL_RC=6 ntfy_push "t" "x" ) >"$T/out" 2>&1; rc=$?
check "curl fails: exit 0, says so" '[[ $rc == 0 ]] && grep -q "ntfy push failed" "$T/out"'
chmod 644 "$NTFY_FILE"
push "t" "x"
check "a readable file is made private, then used" '[[ $(stat -c %a "$NTFY_FILE") == 600 && -e "$T/curl-args" ]]'

echo "== 5 test-push"
rm -f "$NTFY_FILE"
( sched_test_push ) >"$T/out" 2>&1; rc=$?
check "no config: says how to make one" '[[ $rc != 0 ]] && grep -q "NTFY_URL=https://ntfy.sh/" "$T/out"'

finish
