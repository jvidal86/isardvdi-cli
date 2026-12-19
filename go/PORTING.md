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
| ssh, tunnel, viewer, console | todo | Windows: built-in OpenSSH, `mstsc`, virt-viewer |
| vpn, vpn-config, vpn-reload | todo | Windows: WireGuard for Windows (needs administrator); check_vpn_conf rules |
| apikey (create/status/print/qr/revoke/pull) | done | `commands/apikey*.go`, tests `apikey_test.go`, `apikey_qr_test.go`. `--from-browser`: `internal/browsertoken` (Firefox on Linux and Windows; Chromium family incl. Vivaldi on Linux, v10/v11, key from Secret Service or KWallet; pure-Go SQLite on a private copy with its `-wal`), else the paste fallback. Hooks `migrateSecrets`, `apikeyAutoRenew`, `apikeyExpiryWarning` registered (they skip `vpn status`). `qr`: pure-Go encoder (`rsc.io/qr`), half blocks on the alternate screen, Ctrl-C leaves it (exit 130); tested in a real pty too. `pull`: `commands/peer.go` (shared with `web`). Revoke note changed on purpose: the portal now checks keys against `users.api_key` (`api_key_revoked`), so revoking stops the copies. Linux tests only so far |
| deployments, students, deployment | done | `deployments.go`: `deploymentsMatching` (an id picks only that deployment, a name every one containing it), plan + confirm (`-y`; no terminal: refused), one bulk request per deployment or one per desktop with `--group`, per-student reasons, exit 1 only when all failed, `--wait` (only the desktops whose request went through; an already-Failed one isn't done), internal `--summary` for `schedule run` via `e.deploymentBulk`. Tests: `deployments_test.go` (test_deployment.sh sections 1-3 and 5c; section 4 is start/stop/status/extend's, section 5's ssh runs and the 5b ones through ssh wait for `ssh`, their helpers are tested here; section 7 dispatch: `registry_test.go`). Linux tests only so far |
| bastion | done | `bastion.go`: status/on/off/key. on/off is read-modify-write keeping keys, HTTP settings and domains (an unreadable answer is never written back). `key` checks the file in Go (no `ssh-keygen`): private key refused, exactly one key line, blob parsed and checked (`internal/sshkey`, fingerprints match `ssh-keygen -lf`), CRLF `.pub` files and `~` (from HOME/USERPROFILE) accepted. For `ssh`: `e.bastionActive` (server values checked, `errBastionSSHOff`), `bastionEnableHint`, `e.bastionHostConfirmed` (`<config>/bastion-host`). Tests: `bastion_test.go`, `internal/sshkey` (test_deployment.sh sections 5, 5b, 6) |
| web, schedule | todo | `schedule` uses systemd units on Linux; Windows needs Task Scheduler |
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
trigger a sign-in on 401 (`api`), config parsed never executed (`config`).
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

Done in deployment/bastion/media/template: server ids checked before a URL (deployments, desktops, groups, media), bastion target/host/port checked before they can reach ssh, a bastion setting written back only when read as an object, only a public key ever sent (`bastion key`), server text cleaned in every table and message.

Todo (from `tests/test_security.sh`, `test_audit.sh`, `test_reaudit.sh`):
`check_vpn_conf` (accept/refuse list, routes confirmation), RDP file hardening
(`harden_rdp`), SPICE `.vv` hardening, `desktop_state`/`desktop_ip` cleaning at use sites,
ssh option injection (`-oProxyCommand`), `ForwardAgent/ForwardX11=no`, Ctrl-C reaches child
processes, helper file ownership checks, `jwt_exp` float -> integer at every use.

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
- `apikey qr --window`: no window helper (bash's is Python/Qt). A terminal too small for the code
  says how big it must be.
- `apikey pull` runs the other computer's isardvdi through a POSIX shell command (as bash): the
  other computer must be the Linux one. This one may be Windows (built-in OpenSSH `ssh.exe`).
- The VPN (WireGuard tunnel service) needs administrator rights.
- An unsigned `.exe` triggers SmartScreen until it is code-signed.

## Live-account hazards (read before testing against the real portal)

The portal allows ONE login session and ONE API key per account. A real sign-in from this
program logs the web browser out; `apikey create` stops the key the bash version uses. Test with
a separate `ISARDVDI_CONFIG_DIR`, and never run `start`, `stop`, `apikey create`, `reset-vpn` or
the bastion key against the real portal without deciding to.

## Windows checks (run on a Windows host)

    # browsertoken's D-Bus lookup (Linux): dbus-run-session -- env ISARDVDI_TEST_DBUS=1 go test ./internal/browsertoken
    for p in api auth browsertoken commands config jsonx match sanitize secrets sshkey validate; do
      CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go test -c -o /tmp/$p.test.exe ./internal/$p; done
    # run each .test.exe on Windows with '-test.v' (quote it in PowerShell);
    # ISARDVDI_TEST_KEYRING=1 also tests the real Credential Manager.
