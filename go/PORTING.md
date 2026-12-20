# Porting isardvdi to Go (one program for Linux and Windows)

The bash version (`../bin/isardvdi`) stays until this one has parity. **State (2026-12-19): every
bash command is ported** (the help's "NOT YET" list is empty, `registry_test.go` checks it against
the bash dispatcher). CI (`.github/workflows/go.yml`) runs every test on Linux and on Windows
(windows-latest), plus real-Windows tests there (`TestReal*`: Task Scheduler, service query,
adapters, clipboard), and installs the built `.exe` with `install.ps1` in PowerShell 7 and in
Windows PowerShell 5.1 (`irm | iex` style). What only a real Windows PC can show is listed at the
end ("Real Windows PC checklist").

**Run on a real Windows PC (2026-12-19, Windows 11 Home 26300, a normal user without
administrator rights, local account; fake portal, never the real one):**
- every package's tests natively (14 of 14), `TestRealTaskScheduler` (create, query, disable,
  enable, remove a task in `\IsardVDI\` as a normal user, UserId = SID), `TestRealServiceAndAdapters`,
  the Credential Manager round trip (2000-byte secret);
- the real `isardvdi.exe` against `cmd/fakeportal`: `version`, `list` (control characters
  neutralised), `status`, `vpn status [--json]` (real service query), `vpn config` (correctly refused:
  that PC's WireGuard app tunnel already holds the address and network), `viewer` (the `.vv` in
  `%LOCALAPPDATA%\isardvdi-cli`, USB lines off, access for the user, SYSTEM and Administrators only),
  `ssh`/`tunnel` (VPN-down hint), `students`, `schedule list --json`, `web extension`, `forget`
  (deleted the `.vv`), a config folder on `D:` refused;
- a real scheduled class start: `schedule add` -> the task fired 2 min before the slot, ran
  `isardvdi.exe schedule run NAME --from-timer` as the user, logged to `schedule.log`, `schedule
  list` showed it as `last:`, `schedule remove` deleted the task. (That run had no API key, which is
  how the missing log of a failed timer run was found and fixed.)
- the Windows notification: the scheduled task's failure toast (and a manual one) were in Windows'
  notification history for Windows PowerShell's app id, i.e. delivered;
- virt-viewer for Windows (v11.0-256) reads its settings from `XDG_CONFIG_HOME`: with a broken
  `virt-viewer\settings` there, `remote-viewer --debug` says "Couldn't load configuration", without
  the variable it reads `%LOCALAPPDATA%\virt-viewer\settings`. So `console`'s private settings file
  (`share-clipboard=false`) is the one used;
- **against the real portal (2026-12-20, release v0.1.0-rc1 installed with `irm | iex` in
  Windows PowerShell 5.1):** `login` (the sign-in in a private Edge profile, Microsoft account
  entered by the teacher), `list`, `status`, `vpn config` (real config and routes), `vpn up` and
  `vpn down` through the UAC prompt (a dismissed prompt: "nothing was changed"), `vpn status
  [--json]`, traffic over the tunnel, `ssh` to a desktop over the VPN with Windows' `ssh.exe`
  (host key saved under its `isardvdi-<id>` alias), `start`/`stop`, `forget`. That found the 2 s
  port-22 check too short (WireGuard's first handshake after idle: 2.2 s), now 6 s in both builds.
  Not run: `console --rdp` into mstsc (both Windows desktops tried had Remote Desktop off inside).
- **v0.1.0 (2026-12-20), the first full release:** on the laptop `isardvdi update` went from
  v0.1.0-rc1 to v0.1.0 (the running `.exe` moved aside), and the plain `irm .../install.ps1 | iex`
  (no `-Version`) installed v0.1.0, leaving the session's `$ErrorActionPreference` as it was.
- the mstsc password blob (`dpapi` test, natively): CryptUnprotectData gives exactly the UTF-16LE
  password with no terminator, as PowerShell's `ConvertFrom-SecureString` (the documented way to
  write `password 51:b:`) does. Rule: **a change goes
into `internal/` once and ships on both systems.** OS-specific code lives only in
`internal/fsperm` (file permissions), `internal/secrets/running_*.go` (is a keyring there?)
and, later, `internal/platform/{linux,windows}` (VPN, viewer, clipboard, browser lookup).

Build:  `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./cmd/isardvdi`  (also `386`, `arm64`)
Test:   `go test ./...`  - and the same tests natively on Windows (see "Windows checks").
Try without a real account: `cmd/fakeportal` + `ISARDVDI_CA_FILE` + `PORTAL_JWT`.

## Commands

| command | state | notes |
|---|---|---|
| list, status `<desktop>`, get | done | tested on Linux and native Windows |
| status `<deployment> <student>` | done | shared target lookup (`commands/target.go`), bastion-id alias included |
| init, login | done | SSO sign-in (`internal/sso`), tested on Linux (Chromium) and native Windows (Edge) against a fake portal + fake Microsoft; **not yet against the real portal** |
| start, stop | done | `waitStarted`: 5xx/no answer waited out, any other error stops at once, progress line on change + every 10 s; own desktop waits for its IP, a student's for Started only |
| rename, extend | done | rename: your own desktop only, name checked before any request, `--restart` = stop (wait, 2 s polls) -> edit -> start; never edits a desktop that didn't stop. extend: every `description_code` of the portal's `extend_desktop_timeout` explained (bash has the same list); the new time from `scheduled.shutdown` (UTC `%Y-%m-%dT%H:%M%z`) shown in local time; a 5xx keeps exit 75. tests run on Linux and Windows (CI) |
| ssh | done | `ssh.go` + shared `connect.go` (`ensureStarted`, `runChild`, `childStatus`). Own desktop over the VPN (`-o HostKeyAlias=isardvdi-<id> -o ForwardAgent=no -o ForwardX11=no user@ip`), a student's (or `--bastion`) through `bastion.go`'s `bastionActive`/`bastionHostConfirmed` (`-p PORT ... target@host`): bash's exact argv, ssh's exit status passed on (130 after Ctrl-C), `DISPLAY=` for ssh. User from `-l`, config `SSH_USER`, env `SSH_USER`, `isard`; refused if it starts with `-` or holds space/control (`user@domain`, `DOMAIN\user` allowed). Port-22 probe; the "cannot reach" message from this computer's interfaces (`isard-vpn` up -> `vpn reload`; another interface holding the config's address -> update its copy; else `vpn up`): a stand-in until the vpn port has its own state helper. Windows: `ssh.exe` from PATH, else `%SystemRoot%\Sysnative\OpenSSH`, `System32\OpenSSH`. Tests: `connect_test.go` (test_tunnel.sh 4, test_deployment.sh 5/5b ssh runs), `connect_unix_test.go` (Ctrl-C). tests run on Linux and Windows (CI); Windows paths tested from Linux via `GOOS` |
| tunnel | done | `ssh.go`: specs as bash (leading zeros decimal, host checked, a local port given twice refused), all checked and the local ports tested before any request; busy = something answers a dial on 127.0.0.1 OR it can't be listened on (Windows lets a bind on 127.0.0.1 through a 0.0.0.0 listener); hint `ss -ltnp` / `netstat -ano | findstr`. Tests: `connect_test.go` (test_tunnel.sh 1-3, including the real-listener check) |
| viewer | done | `viewer.go`: v4 then v3 path, file or JSON `content`, `hardenVV`; `.vv` in XDG_RUNTIME_DIR / `%LOCALAPPDATA%\isardvdi-cli` / config dir, symlink refused, owner checked, mode 600, atomic; content never printed. Tests: `viewer_test.go` (test_security.sh SPICE hardening) |
| console | done (Windows SPICE clipboard: unverified, see limits) | `viewer.go`: start if needed, `--rdp` checks the WireGuard interface (get-info list or object) and waits for the guest IP, 10 tries for the viewer data, file in a private 700 folder removed when the viewer exits (Ctrl-C included). SPICE: remote-viewer (Windows: PATH, else the newest `VirtViewer*\bin` under Program Files), clipboard off for others' desktops through a private `XDG_CONFIG_HOME`. RDP: `hardenRDP`; FreeRDP (`+dynamic-resolution`, `/clipboard`/`-clipboard`) or Remmina; Windows `mstsc` with CRLF and the guest password as a DPAPI `password 51:b:` blob (`internal/dpapi`), never on a command line nor in Credential Manager; mstsc asks if that fails. `--browser`: `xdg-open` / `rundll32 url.dll,FileProtocolHandler` (never cmd.exe), URL plain https, no quote/backslash. Tests: `viewer_test.go` (test_security.sh/test_audit.sh RDP vectors), `connect_unix_test.go` |
| vpn, vpn-config, vpn-reload | done | `vpn status [--json]`/`up`/`down`/`config [--apply]`/`reload` (alias `restart`), `vpn` alone = config, `vpn-restart`. Allow-list, networks, routes, MTU in `internal/wgconf` (every case of test_security/test_audit/test_reaudit, `wgconf_test.go`); commands in `commands/vpn.go`, test_vpn.sh ported in `vpn_test.go` (exact argv of ip/nmcli/sudo/pkexec/wg-quick and wireguard.exe, for both systems). Linux as bash (NetworkManager, else wg-quick via sudo / sudo -n / pkexec). Windows: `wireguard.exe /installtunnelservice <conf>` / `/uninstalltunnelservice isard-vpn`, state from the `WireGuardTunnel$isard-vpn` service (`internal/wgwin`, read with user rights), local networks from the adapters. Hooks: `vpn` keeps them; the hooks must skip `vpn status`. Not ported on purpose: test_security "your VPN config passes" and test_reaudit "this computer's gateway/DNS are listed" read the real machine (the same parsing is tested on fakes). tests run on Linux and Windows (CI) |
| apikey (create/status/print/qr/revoke/pull) | done | `commands/apikey*.go`, tests `apikey_test.go`, `apikey_qr_test.go`. `--from-browser`: `internal/browsertoken` (Firefox on Linux and Windows; Chromium family incl. Vivaldi on Linux, v10/v11, key from Secret Service or KWallet; pure-Go SQLite on a private copy with its `-wal`), else the paste fallback. Hooks `migrateSecrets`, `apikeyAutoRenew`, `apikeyExpiryWarning` registered (they skip `vpn status`). `qr`: pure-Go encoder (`rsc.io/qr`), half blocks on the alternate screen, Ctrl-C leaves it (exit 130); tested in a real pty too. `pull`: `commands/peer.go` (shared with `web`). Revoke note changed on purpose: the portal now checks keys against `users.api_key` (`api_key_revoked`), so revoking stops the copies. tests run on Linux and Windows (CI) |
| deployments, students, deployment | done | `deployments.go`: `deploymentsMatching` (an id picks only that deployment, a name every one containing it), plan + confirm (`-y`; no terminal: refused), one bulk request per deployment or one per desktop with `--group`, per-student reasons, exit 1 only when all failed, `--wait` (only the desktops whose request went through; an already-Failed one isn't done), internal `--summary` for `schedule run` via `e.deploymentBulk`. Tests: `deployments_test.go` (test_deployment.sh sections 1-3 and 5c; section 4 is start/stop/status/extend's, section 5's ssh runs and the 5b ones through ssh wait for `ssh`, their helpers are tested here; section 7 dispatch: `registry_test.go`). tests run on Linux and Windows (CI) |
| bastion | done | `bastion.go`: status/on/off/key. on/off is read-modify-write keeping keys, HTTP settings and domains (an unreadable answer is never written back). `key` checks the file in Go (no `ssh-keygen`): private key refused, exactly one key line, blob parsed and checked (`internal/sshkey`, fingerprints match `ssh-keygen -lf`), CRLF `.pub` files and `~` (from HOME/USERPROFILE) accepted. For `ssh`: `e.bastionActive` (server values checked, `errBastionSSHOff`), `bastionEnableHint`, `e.bastionHostConfirmed` (`<config>/bastion-host`). Tests: `bastion_test.go`, `internal/sshkey` (test_deployment.sh sections 5, 5b, 6) |
| web (keepalive/pull/push/link/extension) | done | `web*.go`, tests `web_test.go` (test_web.sh 1-2 and 4-9). keepalive: exit 0/3/4/75 and stdout "Web session renewed: valid until YYYY-MM-DD HH:MM (N min)." as bash (the tray parses both; Ctrl-C in the browser lookup: 130); the renew POST is sent in-process, not through `api.Client.Call` (a rejected browser token must be exit 4, nothing retried), with its no-redirect/CA-file HTTP client. Internal `web token` / `web receive` (run over SSH by pull/push, through apikey's `peer.go`) refuse a terminal. Every shared session checked (`checkSharedToken`: JWT shape before any header/file/clipboard, login type, not expired, the API key's account). `link`: our marked block first in `~/.ssh/config` (Windows `%USERPROFILE%\.ssh\config`), replaced atomically, the rest kept byte for byte (CRLF, no final newline); a start marker without its end refuses (bash's awk ate to EOF); symlink refused; a UTF-8 byte order mark stays first, a UTF-16 file is refused; cloudflared path quoted and refused if it holds `"` or `%` (Unix also `$`, backquote, backslash); Windows also finds it under `%ProgramFiles(x86)%`/`%ProgramFiles%\cloudflared`. `extension`: byte-identical to bash's files (`testdata/web-extension`, made by bin/isardvdi), portal host checked before it goes into the JS; Windows default `%USERPROFILE%\isardvdi-session-extension`, WSL as bash. Clipboard: Linux keeps bash's Qt helper `secret_clipboard.py` (`check_helper`, `python3 -I`, session on stdin; a Go-only install without it gets a message pointing to `--print`): xclip/xsel offer one type per run, so they can't offer the text together with `x-kde-passwordManagerHint` (recent wl-copy's `--sensitive` does, Wayland only), and something must stay to empty it after 60 s only if it still holds the session; WSL: bash's PowerShell code (session through a pipe); Windows: `internal/clipboard` (Win32: text + `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory`=0, `CanUploadToCloudClipboard`=0), emptied after 60 s by a detached `isardvdi web clipboard-clear SEQ` that only gets the clipboard sequence number and empties it only if unchanged. Not ported, with reason: test_web.sh 3 (`browser_token.usable`: `internal/browsertoken`'s tests), 7 `node --check` (the files are byte-identical to bash's), 8 (the Python helper itself, unchanged; its install is install.sh's), 10 (apikey pull: `apikey_test.go`), "token never on curl's command line" (no curl: the header is set in-process; the request log checks it). tests run on Linux and Windows (CI) |
| schedule | done | `schedule.go`, `schedule_timers.go`, `schedule_notify.go`: list [--json] / add / edit (--rename, --no-group) / enable / disable / remove / run [--from-timer] / test-push. Same `schedules.json` (key order, `jq .` layout, deployments sorted by id) and `schedule.log` as bash, which read the same files on Linux. Linux: systemd user units byte for byte as bash (unit folder from `XDG_CONFIG_HOME` / `HOME`), `ExecStart` = this binary (refused with spaces, `%`, quotes, backslash). Windows: one Task Scheduler task per schedule, `\IsardVDI\isardvdi-schedule-NAME`, from a UTF-16LE task XML (`schtasks /Create /XML /F`; one weekly trigger per slot in local time, `StartWhenAvailable` false, `InteractiveToken`, runs on battery, 15 min limit, on/off as the XML's `Enabled`, set by re-creating the task rather than `schtasks /Change`: one call, and the task can't drift from the file or stay deleted), `/Delete /F` to remove; `next` computed from the slots when `/Query` finds the task (schtasks prints localised dates). Both: a refused timer puts the file back byte for byte and removes the new timer (the rollback goes through every name; bash's stops at the first failure and could leave a renamed schedule's new timer). `run`: API key required (never a sign-in), only Stopped/Failed through `e.deploymentBulk`, >15 min late skipped from the timer, 4 tries 30 s apart from the timer, ok/PARTIAL/FAILED from the returned counts (no SUMMARY line). ntfy in Go `net/http` (no redirects, 15 s, URL and token never on a command line or in a message); notifications: notify-send / a PowerShell toast with the text in environment variables. Hint also matches Go's "API key expired on". Tests: `schedule_test.go`, `schedule_notify_test.go` (every check of test_schedule.sh 1-7, test_ntfy.sh 1-5, test_revoked.sh 3). tests run on Linux and Windows (CI) |
| media | done | `media.go`: list/status/add/desktop/installs. Your own media win over shared ones; the shared list is optional, your own failing is an error; `add` never retries the POST, waits on `e.Now` with only temporary errors retried, `ISARDVDI_MEDIA_TIMEOUT` checked before creating; `installs FILTER` is a case-insensitive regexp (plain text if it isn't one). Tests: `media_test.go` (test_media.sh sections 2-4 and 6's hardware check; section 1 is `internal/api`'s, 6's viewer check waits for `viewer`) |
| template | done | `template.go`: list/create. Desktop by bash's `find_desktop` (your own), must be Stopped; every `--group` found (exact name or id, `validate.ID`) before the POST. Tests: `template_test.go` (test_media.sh sections 5, 6) |
| forget | done | `commands/forget.go`, `forget_test.go`: refuses while the `isard-vpn` interface is up with the VPN file there (wg-quick needs it); deletes both sign-in profiles (`sso-profile` and bash's `browser-profile`) |
| update, version | done | update: latest GitHub Release (release.yml), this system's binary checked against SHA256SUMS, downloads only from GitHub hosts (redirects too), written next to the program and renamed over it (Windows: the running .exe becomes .old, removed at the next run); --check; daily notice hook (not for dev builds, ISARDVDI_UPDATE_CHECK=0). Differs from bash on purpose: releases, not commits (bash: git pull / install.sh at main) | 

## Invariants carried over from the bash tests (each needs a Go test)

Done: C0/C1/DEL stripping (`sanitize`), URL/IP/UUID/id/path validation (`validate`), match by
name incl. non-string names and non-UUID ids (`match`), `exp` claim never evaluated as code
(`auth`), private files written atomically with no temp file left (`config.WriteFile`), secret
store never loses a secret to a half-working keyring and never turns "keyring locked" into "no
key" (`secrets`), tokens only over HTTPS, never follow a redirect, API key / browser token never
trigger a sign-in on 401 (`api`), config parsed never executed (`config`), VPN config allow-list,
private networks that miss the local ones (LAN, gateway, DNS), routes remembered and changes
confirmed in a terminal, checked again before every root/administrator use, written atomically
private and never printed (`wgconf`, `commands/vpn.go`).

Done for ssh/tunnel/viewer/console: RDP hardening (`hardenRDP`, test_security + test_audit
vectors), SPICE hardening (`hardenVV`), ssh option injection (server bastion host/port/target,
tunnel specs, `-l`/config user all checked; `TestSSHServerValuesRefusedBeforeSSH`,
`TestTunnelRefusesBadSpecsBeforeAnyCall`, `TestSSHUserCannotBecomeAnOption`),
`ForwardAgent/ForwardX11=no` (exact argv tests), junk server IP never reaches ssh, Ctrl-C reaches
the child and the program survives to clean up (`TestCtrlCDoesNotKillUs`), viewer file private
(no predictable shared-tmp name, symlink refused, 600, atomic). Not ported on purpose: the
`/dev/tcp` probe injection check (Go dials a validated IP, no shell); "no plain `timeout N`"
(no shell `timeout` in Go).
apikey/forget (`apikey*_test.go`, `forget_test.go`, `browsertoken`): a new or pulled key is checked
(JWT shape, `type`/`session_id`, numeric `exp`, same account) before it is stored; another
account's browser session is never sent; two logged-in accounts without a user id are refused;
cookie databases read from a private copy, deleted at once; the key never printed (`print` refuses
a terminal) and never on a command line (QR built in-process, PNG on the helper's stdin); peer ssh
runs fixed words only, `-T -o ForwardAgent=no -o ForwardX11=no --`, destination validated; the
renewal hook is throttled to once an hour and never stops the command; a failed server revoke
still deletes the local key; the Qt helper's ownership is checked (`check_helper`).
Not ported, with reason: the keyring self-tests of `test_apikey.sh` (covered by `secrets`);
"window helper installed/refuses empty input" (bash's Python helper, reused unchanged);
"inherited `_ISARDVDI_LOGIN_TOKEN`" (no such variable here: `auth.Auth.ForceLoginToken`).

web (`web_test.go`): no session ever printed, on a command line (ssh's stdin, the helper's stdin, PowerShell's pipe; the Windows clearer gets only a sequence number) or on a terminal (`token`/`pull --print` refuse one); another account's session, an API key or an expired token never installed, sent or stored; the received session stored private and atomically and deleted when it has ended; peer ssh: fixed words, `-T -o ForwardAgent=no -o ForwardX11=no --`, destinations validated before anything runs; the SSH config never written through a symlink and the user's lines kept.

Done in deployment/bastion/media/template: server ids checked before a URL (deployments, desktops, groups, media), bastion target/host/port checked before they can reach ssh, a bastion setting written back only when read as an object, only a public key ever sent (`bastion key`), server text cleaned in every table and message.

Done in schedule: a unit or task line only from a checked name and slots (checked again when the
timer is written), the program path refused where systemd or Task Scheduler would misread it,
stored deployment ids checked as UUIDs before the bulk start, server text never in a notification
or a push (only our own text; the log keeps it cleaned), the ntfy URL and token only through
`net/http` (https, plain http only on localhost, no redirects, never printed), toast text only
through environment variables (never in the PowerShell script).

Todo (from `tests/test_security.sh`, `test_audit.sh`, `test_reaudit.sh`):
`desktop_state`/`desktop_ip` cleaning at use sites, helper file ownership checks, `jwt_exp`
float -> integer at every use.

## Sign-in (the riskiest piece) - what is known

Tested on this Windows machine (Edge 157), with throwaway programs and a local page, never the
real portal:
- `chromedp` (v0.23, pipe transport) drives the **installed Edge** headless: no browser download.
- A persistent profile keeps cookies between runs **if the browser is closed cleanly**: use ONE
  browser context, call `chromedp.Cancel(ctx)` on it *first*, then give it a moment to exit.
  Cancelling a derived (timeout) context first, or killing the browser, loses the cookies.
- `chromedp.DefaultExecAllocatorOptions` are an old Puppeteer list; minimal flags work
  (`NoFirstRun`, `NoDefaultBrowserCheck`, `headless`, `ExecPath`, `UserDataDir`).
- Done (2026-12-17): `internal/sso` ports `../lib/sso_login.py` step by step. Differences on
  purpose: Microsoft is recognised by the URL's **host** (not a substring of the whole URL), the
  account goes into the tile selector as a quoted CSS string and every JS argument as JSON (never
  as code), the timeout covers the whole sign-in (the bash one adds 20 s for the button), and
  Ctrl-C closes the browser cleanly.
- Browser order (`FindBrowser`): `$ISARDVDI_BROWSER`; Windows: Edge, then Chrome; Linux:
  google-chrome, chromium, microsoft-edge, then Playwright's Chromium from the bash installer.
- Profile: `<config dir>/sso-profile`, not the bash version's `browser-profile` (that one is
  Playwright's Chromium; a profile opened by a newer browser can't go back to an older one). So
  the first Go sign-in asks Microsoft once even where the bash version was signed in.
- Tests (`internal/sso/sso_test.go`) drive the real browser against a fake portal and a fake
  Microsoft on two host names; the key one signs in, closes, and signs in again headless with no
  account and no password, which only works if the browser saved Microsoft's cookie.
  `go test -short` skips them. chromedp is pinned to v0.23.0 (generic `Action[T]` API; tidy may
  offer v0.24, which changed it again).
- Not yet: the **real portal** (needs a decision: it logs the web browser out), and the visible
  window on Windows (same code path as headless but for the flags).

## Known limits on Windows

- Chrome/Edge cookies are encrypted with app-bound encryption: `apikey create --from-browser`
  cannot read them. Firefox (also the Microsoft Store one) and the paste-the-cookie fallback are
  the supported paths; the command says so when it falls back.
- The VPN (WireGuard for Windows' tunnel service) needs administrator rights: run from an elevated
  terminal, `vpn up/down` calls wireguard.exe directly; otherwise it starts that one wireguard.exe
  call through the UAC prompt (ShellExecute "runas", no window) and then waits up to 30 s for the
  service to run or go, since a program started that way can't be waited for. A dismissed prompt
  stops with "nothing was changed"; no prompt is possible from a session without a desktop.
- wireguard.exe does **not** copy the config: the service runs as SYSTEM with the path on its command
  line and reads the file at every start, and it starts with Windows until `vpn down` uninstalls it.
  So the file must stay where it is while the service is installed (`forget` must refuse then, see
  `vpnConfInUse`), the check before `up` is not the last read (only the user can change the file),
  and the config folder must be inside the user's profile (`ISARDVDI_CONFIG_DIR` elsewhere is
  refused for `up`). `config --apply` and `reload` restart it as uninstall + install, so from a
  terminal that isn't elevated they show the UAC prompt twice. `down` also removes our service when
  it is installed but stopped (it would start again with Windows), and waits until it has fully
  stopped, since wireguard.exe's uninstall returns before that and an install over it would fail.
- `internal/wgwin`: the service query and the adapter list run on CI's Windows; the UAC prompt and a
  real tunnel service ran on a real PC (2026-12-20: `vpn up`/`down` as a normal user, see the top). "Up" means the service is Running (WireGuard reports Start pending
  while it reads the config and creates the adapter); one that stops on its own is reported with its
  exit code.
- A tunnel the WireGuard app runs (a config imported there, even under the same name) is "other":
  `down`/`reload` leave it alone and `up` won't replace it, as with another tool's tunnel on Linux.
- No WSL MTU default on native Windows (no WSL NAT); `ISARDVDI_VPN_MTU` still applies. The Linux build
  running inside WSL keeps the 1280 default, as bash.
- `apikey qr --window`: no window helper (bash's is Python/Qt). A terminal too small for the code
  says how big it must be.
- `apikey pull` runs the other computer's isardvdi through a POSIX shell command (as bash): the
  other computer must be the Linux one. This one may be Windows (built-in OpenSSH `ssh.exe`).
- An unsigned `.exe` triggers SmartScreen until it is code-signed.
- `web keepalive` / `web push` read only Firefox's portal session on Windows (the apikey limit above): with
  the portal open in Edge or Chrome, keepalive exits 3 and says so; push asks to paste the session (the
  extension's "Copy this browser's session" button copies it).
- `web pull` / `web push` / `web link`: the other computer runs the Linux isardvdi (the remote command is POSIX
  shell, as for `apikey pull`); `link --cloudflare` writes `ProxyCommand "C:\...\cloudflared.exe" access ssh
  --hostname %h` (Windows' OpenSSH needs the full path, quotes allowed); not yet tried with the real
  cloudflared on Windows.
- `web pull`'s Windows clipboard (`internal/clipboard`, `OpenClipboard(NULL)` as common Go clipboard
  libraries do): `TestRealClipboard` runs on CI's Windows (`ISARDVDI_TEST_CLIPBOARD=1`); that Win+V's
  history doesn't list it needs a desktop session to check. The 60 s clearer is a detached copy
  of isardvdi.exe (no window); it runs the usual before-command checks, which are throttled and quiet there.
- `console --rdp` uses mstsc. mstsc ignores a plain `password:s:`, so the guest password goes into
  the private `.rdp` as a DPAPI blob for this user (`password 51:b:`); where policy forbids saved
  RDP passwords mstsc asks for it (it is in the desktop's settings in the portal). The blob's format
  was checked on a real PC; mstsc against the real gateway was not (the user skipped it on
  2026-12-20: no test desktop had Remote Desktop on inside).
- `console` (SPICE) turns the clipboard off for students through `XDG_CONFIG_HOME`: virt-viewer
  v11.0-256 for Windows was shown to read its settings from there (see the top). Copy/paste in a real
  student console is still worth one look.
- `schedule` on Windows (Task Scheduler): `TestRealTaskScheduler` creates, queries, disables,
  enables and removes a real task on CI's Windows (UTF-16LE XML accepted, `InteractiveToken`, weekly
  triggers 2 min early), and on a real PC as a normal user, where a task also fired (see the top).
  `<UserId>` is the user's SID, else `DOMAIN\user`. The toast (shown under Windows PowerShell's app
  id) was delivered on the real PC. If it ever doesn't show, the log and `schedule list` still have
  the result, and the phone push (ntfy) works the same.
- A scheduled class start runs `isardvdi.exe` (a console program) from Task Scheduler, so a console
  window opens for the run (up to about 2 minutes with retries); closing it stops the run. The task runs only while the user is logged on (no password is
  stored), like the systemd user timer.
- Settings live in the roaming `%APPDATA%\isardvdi-cli` (`os.UserConfigDir`). On a domain PC with
  roaming profiles the `.in-keyring` marker roams but the Credential Manager entry doesn't: on another
  PC the key reads as "keyring can't be read" (run `apikey create` there). A config folder outside the
  user's folders is refused (its permissions may let other users in).
- `tunnel` on a port Windows reserved (Hyper-V/WSL/Docker ranges) says "in use";
  `netsh interface ipv4 show excludedportrange protocol=tcp` lists them.
- `apikey qr` needs a console that understands escape sequences (Windows 10 1809+, not "legacy
  console").
- The `.rdp` file is UTF-8 (mstsc writes UTF-16LE); a non-ASCII user name in it is untested.
- A console whose terminal window is closed is killed before it can delete its connection file; the
  next `console` deletes such folders (older than 10 minutes).
- Antivirus: an unsigned program that reads browser cookies and uses the clipboard may be flagged.
- `console --browser` passes the noVNC URL (with the one-time viewer cookie) on rundll32's
  command line, as bash does with xdg-open.

## Small differences from bash (on purpose)

- Exit 75 for every temporary failure (timeout, 5xx) as the help's EXIT STATUS says; bash turns some
  into 1 (`|| exit 1`).
- Extra arguments are refused (`get A B`, `forget X`, `apikey print X`, `schedule list X`...); bash
  ignores them.
- `ISARDVDI_START_TIMEOUT` and `ISARDVDI_MEDIA_TIMEOUT` are checked before anything is sent (bash
  would start the desktop or create the media, then time out at once with 0 or a non-number).
- `ISARDVDI_CONFIG_DIR` (Go only) is refused by `schedule add/edit/enable/disable`: a timer runs
  with none of the shell's variables, so it would read the default settings folder.
- `schedule run --from-timer` without an API key logs `FAILED: no API key` and notifies (bash only
  prints it; under systemd the journal keeps it, a Windows task keeps nothing).
- `ssh -l USER` refuses a user starting with `-` or holding spaces/control characters.
- `tunnel` tells a port this user may not listen on (below 1024 on Linux, a reserved range on
  Windows) from one in use; bash only dials it, and ssh fails after logging in.
- `console` deletes `isardvdi-console-*` folders older than 10 minutes (on Linux too), left by a
  console that was killed; the viewer read its file at start.
- `console --rdp` also accepts `interfaces` as an object keyed by name (apiv4 sends a list).
- `console --rdp` checks the WireGuard interface before starting the desktop (bash starts it, then
  refuses), and waits out the portal's `rdp_not_ready` (409) up to the start timeout with a note,
  then names the likely cause (Remote Desktop off inside Windows); bash fails after 10 tries (20 s).
- `schedule.log` day names are English (bash's `date +%a` follows the locale).
- `PORTAL_JWT` from the environment is used (a testing aid with `cmd/fakeportal`); bash unsets it.
  Neither it nor `ISARDVDI_PASSWORD` reaches a child program.
- The before-command hooks (secret migration, key renewal) skip `init`, `login`, `forget`, `update`
  and `vpn status`; bash migrates secrets before every command but help.
- `forget` also deletes `ntfy.conf` and the viewer's `.vv` files.

## Live-account hazards (read before testing against the real portal)

The portal allows ONE login session and ONE API key per account. A real sign-in from this
program logs the web browser out; `apikey create` stops the key the bash version uses. Test with
a separate `ISARDVDI_CONFIG_DIR`, and never run `start`, `stop`, `apikey create`, `reset-vpn` or
the bastion key against the real portal without deciding to.

`schedule add/edit/enable/disable/remove` on Linux rewrites the live systemd user units of the
teacher's classes (they read the same `schedules.json`), and the units' `ExecStart` then points to
the Go binary instead of `bin/isardvdi`. Test only with `HOME`, `XDG_CONFIG_HOME` and
`ISARDVDI_CONFIG_DIR` pointing at temp folders and no real `systemctl` in `PATH`; never run
`schedule test-push` with the real `ntfy.conf` (it reaches the teacher's phone).

## Real Windows PC checklist (what CI can't show)

Use a non-administrator terminal unless a step says otherwise; ideally a local account and a school
(Azure AD) account.

1. Install with `irm .../install.ps1 | iex` in Windows PowerShell 5.1; `isardvdi version`; `update`.
2. `init` (Edge sign-in against the real portal) in a separate `ISARDVDI_CONFIG_DIR` (one session per
   account: it logs the browser out).
3. `schedule add` for a test deployment: is the task created (UserId as SID)? Let it fire: console
   window, toast, `schedule list`.
4. `vpn up` (UAC prompt: dismiss once, then accept), `vpn status`, reboot, `vpn down`.
5. `console --rdp` (mstsc uses the password?), `console` SPICE on a student's desktop (copy/paste off?),
   close the terminal during a console and check `%LOCALAPPDATA%\isardvdi-cli` afterwards.
6. `ssh`, `tunnel` (Ctrl-C: `$LASTEXITCODE` 130).
7. `web pull` (Win+V doesn't list the session, the clipboard is emptied after 60 s), `web link
   --cloudflare` with the real cloudflared.
8. `apikey create --from-browser` with Firefox open (normal and Microsoft Store); `apikey qr` in Windows
   Terminal and the old console.
9. Defender's protection history after the steps above.

## Windows checks (run on a Windows host)

    # browsertoken's D-Bus lookup (Linux): dbus-run-session -- env ISARDVDI_TEST_DBUS=1 go test ./internal/browsertoken
    for p in api auth browsertoken clipboard commands config dpapi jsonx match sanitize secrets sshkey validate wgconf wgwin tty; do
      CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go test -c -o /tmp/$p.test.exe ./internal/$p; done
    # run each .test.exe on Windows with '-test.v' (quote it in PowerShell);
    # ISARDVDI_TEST_KEYRING=1 also tests the real Credential Manager.

## Lessons learned (v0.1.0, 2026-12-20)

What the release work taught, for the next review:

- **Real runs find what tests can't.** CI and fakes were green, yet the first real-portal session found three
  bugs: the 2 s port-22 check failed on WireGuard's first handshake after idle (2.2 s measured; now 6 s in
  both builds), `console --rdp` started a desktop before checking it could do RDP, and it gave up on the
  portal's `rdp_not_ready` while Windows was still booting. Measure on the real thing before choosing a timeout.
- **Test the published path, not a local copy.** `irm install.ps1 | iex` and `isardvdi update` only work
  once a non-pre-release exists (`releases/latest` skips `-rc` tags), so they were checked after the v0.1.0
  tag, on the laptop, from GitHub.
- **A release needs words, not just files.** `--generate-notes` alone gave a page with only a changelog link.
  `.github/release-notes.md` (install steps, warnings, which file is for what) now heads every release, and
  `install.ps1` prints the three things a new Windows user must know (unsigned program, own account, admin
  only for the VPN).
- **Driving a Windows laptop from Linux:** the reverse-tunnel ssh link drops; run long steps detached
  (`Start-Process -WindowStyle Hidden -RedirectStandardOutput`) and poll the file. Windows PowerShell 5.1:
  quote `'-test.v'`-style flags; `R` is an alias. Use a separate `ISARDVDI_CONFIG_DIR`, and remember the
  portal allows one web session per account (a test sign-in logs the teacher's browser out).
- **Ask what a desktop is before starting it.** Two desktops tried for the RDP check had no Remote Desktop
  (one is Linux), and WIN-SRV-26-nou is a sysprepped template base: booting it spent the sysprep. Re-sealing
  it from the setup screen (Shift+F10) needed `SkipRearm=1` (rearms used up, `0xc004d307`), sysprep's state
  values reset (`GeneralizationState=7`, `CleanupState=2`) and an empty `HKLM\SYSTEM\MountedDevices` recreated.
- **Know when to stop.** The `mstsc` login check was optional; chasing it to satisfy an automatic goal check
  cost the teacher time. The owner decides what "done" means; an untested item goes in this file, not into
  more machine starts.
