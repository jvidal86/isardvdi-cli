# Porting isardvdi to Go (one program for Linux and Windows)

The bash version (`../bin/isardvdi`) stays until this one has parity. Rule: **a change goes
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
| rename, extend | done | rename: your own desktop only, name checked before any request, `--restart` = stop (wait, 2 s polls) -> edit -> start; never edits a desktop that didn't stop. extend: every `description_code` of the portal's `extend_desktop_timeout` explained (two more than bash: `desktop_no_timeout_rule`, `desktop_extend_time_too_short`); the new time from `scheduled.shutdown` (UTC `%Y-%m-%dT%H:%M%z`) shown in local time; a 5xx keeps exit 75. Linux tests only so far |
| ssh, tunnel, viewer, console | done | `ssh.go`, `viewer.go`, shared `connect.go` (`ensureStarted`, `runChild`, own bastion connect + TOFU host file). ssh/tunnel: VPN (`HostKeyAlias=isardvdi-<id>`) or bastion (`-p PORT target@host`), exact bash argv, ssh's exit status passed on (130 after Ctrl-C), user/IP/host/port/target checked before ssh, port-22 probe + tunnel state message from interfaces (`isard-vpn` up, or another holding the config's address; the vpn agent's helper should replace it). Windows: `ssh.exe` from PATH, else `%SystemRoot%\Sysnative|System32\OpenSSH`. tunnel: busy local port = answers a dial OR can't be listened on. viewer: `.vv` in XDG_RUNTIME_DIR / `%LOCALAPPDATA%\isardvdi-cli` / config dir, symlink refused, owner/mode fixed, atomic 600. console: SPICE (remote-viewer; Windows: PATH or `%ProgramFiles%\VirtViewer*\bin`), clipboard off for students via a private `XDG_CONFIG_HOME`; `--rdp` FreeRDP/Remmina, Windows `mstsc` with the password as a DPAPI `password 51:b:` blob (`internal/dpapi`), never on a command line; `--browser` xdg-open / `rundll32 url.dll,FileProtocolHandler` (no cmd.exe), URL must be plain https without quotes/backslashes. Tests: `connect_test.go`, `viewer_test.go`, `connect_unix_test.go` (Ctrl-C, re-execs the test binary). Linux tests only so far; the Windows paths are tested from Linux via `GOOS` |
| vpn, vpn-config, vpn-reload | todo | Windows: WireGuard for Windows (needs administrator); check_vpn_conf rules |
| apikey (create/status/revoke/pull/qr) | todo | `--from-browser`: Firefox + paste fallback on Windows (see below) |
| deployments, deployment, students, bastion | todo | |
| web, schedule | todo | `schedule` uses systemd units on Linux; Windows needs Task Scheduler |
| media, template, forget | todo | |
| update, version | version done | update: replace the binary from GitHub Releases |

## Invariants carried over from the bash tests (each needs a Go test)

Done: C0/C1/DEL stripping (`sanitize`), URL/IP/UUID/id/path validation (`validate`), match by
name incl. non-string names and non-UUID ids (`match`), `exp` claim never evaluated as code
(`auth`), private files written atomically with no temp file left (`config.WriteFile`), secret
store never loses a secret to a half-working keyring and never turns "keyring locked" into "no
key" (`secrets`), tokens only over HTTPS, never follow a redirect, API key / browser token never
trigger a sign-in on 401 (`api`), config parsed never executed (`config`).

Done for ssh/tunnel/viewer/console: RDP hardening (`hardenRDP`, test_security + test_audit
vectors), SPICE hardening (`hardenVV`), ssh option injection (server bastion host/port/target,
tunnel specs, `-l`/config user all checked; `TestSSHServerValuesRefusedBeforeSSH`,
`TestTunnelRefusesBadSpecsBeforeAnyCall`, `TestSSHUserCannotBecomeAnOption`),
`ForwardAgent/ForwardX11=no` (exact argv tests), junk server IP never reaches ssh, Ctrl-C reaches
the child and the program survives to clean up (`TestCtrlCDoesNotKillUs`), viewer file private
(no predictable shared-tmp name, symlink refused, 600, atomic). Not ported on purpose: the
`/dev/tcp` probe injection check (Go dials a validated IP, no shell); "no plain `timeout N`"
(no shell `timeout` in Go).

Todo (from `tests/test_security.sh`, `test_audit.sh`, `test_reaudit.sh`):
`check_vpn_conf` (accept/refuse list, routes confirmation), `desktop_state`/`desktop_ip` cleaning
at use sites, helper file ownership checks, `jwt_exp` float -> integer at every use.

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
  cannot read them. Firefox and the paste-the-cookie fallback are the supported paths.
- The VPN (WireGuard tunnel service) needs administrator rights.
- An unsigned `.exe` triggers SmartScreen until it is code-signed.
- `console --rdp` uses mstsc. mstsc ignores a plain `password:s:`, so the guest password goes into
  the private `.rdp` as a DPAPI blob for this user (`password 51:b:`); where policy forbids saved
  RDP passwords mstsc asks for it (it is in the desktop's settings in the portal). Not yet tried
  against the real gateway on Windows.
- `console` (SPICE) turns the clipboard off for students through `XDG_CONFIG_HOME`, which GLib
  documents as honoured on Windows too; **not yet verified with virt-viewer for Windows** (check
  that copy/paste is off in a student's console before relying on it).
- `console --browser` passes the noVNC URL (with the one-time viewer cookie) on rundll32's
  command line, as bash does with xdg-open.

## Live-account hazards (read before testing against the real portal)

The portal allows ONE login session and ONE API key per account. A real sign-in from this
program logs the web browser out; `apikey create` stops the key the bash version uses. Test with
a separate `ISARDVDI_CONFIG_DIR`, and never run `start`, `stop`, `apikey create`, `reset-vpn` or
the bastion key against the real portal without deciding to.

## Windows checks (run on a Windows host)

    for p in api auth commands config dpapi jsonx match sanitize secrets validate; do
      CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go test -c -o /tmp/$p.test.exe ./internal/$p; done
    # run each .test.exe on Windows with '-test.v' (quote it in PowerShell);
    # ISARDVDI_TEST_KEYRING=1 also tests the real Credential Manager.
