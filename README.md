# isardvdi-cli

Command-line control of [IsardVDI](https://www.isardvdi.com) virtual desktops through its REST API (v4),
with SAML/Microsoft Entra single sign-on, WireGuard VPN setup and one-command SSH into a desktop.
Built for the Catalan education portal (`elmeuescriptori.gestioeducativa.gencat.cat`, the default),
but any IsardVDI URL works.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/jvidal86/isardvdi-cli/main/install.sh | sh
```

Installs `~/.local/bin/isardvdi` and its helpers in `~/.local/share/isardvdi-cli/` (the program needs
no sudo). It then **checks everything isardvdi needs and offers to install what is missing**, asking
before each step:

```
isardvdi-install: checking what isardvdi needs ('required' = ...):
  ok       curl - talks to the IsardVDI API
  missing (recommended) libsecret-tools - keeps the API key in the system keyring
  MISSING (required)    Python 'playwright' + Chromium - the Microsoft sign-in; ...
isardvdi-install: Install with sudo: apt-get install libsecret-tools python3-cryptography ? [Y/n]
isardvdi-install: Install Playwright + Chromium for your user (pip, ~150 MB ...)? [Y/n]
```

| | What | Installed how |
|---|---|---|
| required | `curl`, `jq`, `python3`, `ssh` (openssh-client) | `sudo apt-get install` |
| required for sign-in | Python `playwright` + its Chromium (not in apt) | `pip --user` + `playwright install chromium`, then Chromium's system libraries with `sudo apt-get` |
| recommended | `libsecret-tools` (keyring), `python3-cryptography`, `wireguard-tools` (VPN), `virt-viewer` (console) | `sudo apt-get install` |
| optional | `qrencode`, `python3-pyqt5` (clipboard/QR windows), `freerdp3-x11` (`console --rdp`) | only with `ISARDVDI_INSTALL_DEPS=all` |

Automatic apt installs need a Debian/Ubuntu system with `sudo`; elsewhere the installer prints the
package names. Without a terminal to ask on, nothing is installed and the commands are printed.

```sh
curl -fsSL https://raw.githubusercontent.com/jvidal86/isardvdi-cli/main/install.sh | ISARDVDI_INSTALL_DEPS=1 sh    # install it all, no questions
curl -fsSL https://raw.githubusercontent.com/jvidal86/isardvdi-cli/main/install.sh | ISARDVDI_INSTALL_DEPS=all sh  # ... plus the optional ones
curl -fsSL https://raw.githubusercontent.com/jvidal86/isardvdi-cli/main/install.sh | ISARDVDI_INSTALL_DEPS=0 sh    # only report what is missing
```

Pin a version with `ISARDVDI_REF=<tag-or-commit>`; change locations with `BIN_DIR` / `DATA_DIR`.
Piping a script into `sh` runs whatever the URL serves at that moment. To check first, download
`install.sh`, read it, and run it with `ISARDVDI_REF` set to a full commit hash, which can't be
changed afterwards.

### Updating

```sh
isardvdi update            # install the newest version (in a git clone: git pull)
isardvdi update --check    # only say whether there is one, and what changed
isardvdi version
```

`update` asks GitHub for the newest commit on `main` and runs that commit's `install.sh` over your
installation (same folders). In a terminal, `isardvdi` also says once a day when a newer version
exists; it never installs anything by itself (`ISARDVDI_UPDATE_CHECK=0` turns the notice off).

### Windows (native, no WSL)

A single `isardvdi.exe` (the Go build in [`go/`](go/), the same commands as the Linux version), from
the [GitHub Releases](https://github.com/jvidal86/isardvdi-cli/releases). In PowerShell (no
administrator needed):

```powershell
irm https://raw.githubusercontent.com/jvidal86/isardvdi-cli/main/install.ps1 | iex
```

It checks the download against the release's `SHA256SUMS`, installs to
`%LOCALAPPDATA%\Programs\isardvdi` and adds that folder to your PATH. `isardvdi update` installs a
newer release later. It uses what Windows has or you install: the built-in OpenSSH client (`ssh`,
`tunnel`), `mstsc` (`console --rdp`), [virt-viewer](https://virt-manager.org/download.html)
(`console`, SPICE), [WireGuard for Windows](https://www.wireguard.com/install/) (`vpn up`, asks for
administrator rights) and Edge for the Microsoft sign-in. The API key goes to Windows Credential
Manager; class schedules become Task Scheduler tasks. The program is not signed yet, so an
antivirus or SmartScreen may warn about it the first time. Windows-specific limits (Firefox only for
`--from-browser`, what was tested on a real PC) are in [go/PORTING.md](go/PORTING.md).

## First run

```sh
isardvdi init      # URL, account hint, default SSH user; opens a browser for the Microsoft sign-in
isardvdi list      # your desktops: name, state, IP, id
```

No password is stored. The browser profile in `~/.config/isardvdi-cli/browser-profile` keeps the
Microsoft SSO so later token refreshes are silent; when Microsoft asks again, run `isardvdi login`.

### Stay logged in on the web: API key

IsardVDI allows **one login session per user**: every time the CLI signs in, your web browser is
logged out (and vice versa). Teachers and other `advanced` users can avoid this with an API key,
which has no session:

```sh
isardvdi apikey create --from-browser   # key valid 90 days (--days N, at most 365)
isardvdi apikey status
```

**On the phone:** `isardvdi apikey qr` shows the key as a QR code for the mIsardVDI app's *Scan QR
code* button (needs `sudo apt install qrencode`). It is drawn on the terminal's alternate screen
and wiped when you press Enter, so it stays in no scrollback; if the terminal is too small (about
85x45) it opens in a small window instead (`--window` forces that). Anyone who sees the code has
the key until it expires, so don't show it on a projector or a shared screen.

**Two computers:** IsardVDI keeps one key per account, so creating a key on the second computer
stops the first one's. Copy it instead: once `isardvdi web link` has set up the other computer (see
"One web session on both computers"), `isardvdi apikey pull` fetches its key over SSH and checks it's
the same account.

`--from-browser` creates the key with the portal session of the web browser on this computer, so
the browser stays logged in (a key can't create its own replacement, and a Microsoft sign-in would
log the browser out). Have the portal open in your browser when you run it. Firefox and the
Chromium-based browsers (Chrome, Chromium, Vivaldi, Brave, Edge) are read automatically; their
cookie key comes from KWallet or the Secret Service, and KWallet may ask once whether to allow
`isardvdi-cli`. Only the portal's cookie is read. If no session is found, the CLI asks you to paste
the cookie: DevTools (F12) → Application (Firefox: Storage) → Cookies → the portal, value of
`isardvdi_session` (or `authorization`). Easier: add this bookmark once (any name, e.g.
*IsardVDI session*); clicking it on a portal page copies the session to the clipboard:

```
javascript:(()=>{const m=document.cookie.match(/(?:^|;\s*)(?:isardvdi_session|authorization)=([^;]+)/);if(!m){alert('Log in to the IsardVDI portal first, then click this bookmark on a portal page.');return}const t=decodeURIComponent(m[1]);navigator.clipboard.writeText(t).then(()=>alert('IsardVDI session copied. In the terminal run:  isardvdi apikey create --from-browser  and paste it.'),()=>prompt('Copy this (Ctrl+C), then run: isardvdi apikey create --from-browser',t))})()
```

The session then stays in your clipboard, and in clipboard history tools such as Klipper, until
you copy something else: copy something else after pasting it.

From then on the CLI only uses the key, which it keeps in the system keyring. In the key's last 30
days it renews itself the same way, at most once an hour, whenever the portal is open in your
browser. It only reminds you if that keeps failing for two weeks.

### WSL and Ubuntu 22.04

Everything works under WSL (tested with Ubuntu 22.04's jq, curl, Python and FreeRDP 2), with two
differences:

- **No keyring** unless you set one up: the API key is kept in `~/.config/isardvdi-cli/apikey`
  (mode 600, inside the Linux filesystem).
- **Renewal from a Windows browser:** the key renews itself only from the Windows **Firefox**
  (best effort). Chrome and Edge on Windows lock their cookie file and encrypt it with a key Linux
  can't use, so with them, when the reminder appears (last 14 days), click the bookmark above on the
  portal and run `isardvdi apikey create --from-browser`, then paste.

The Microsoft sign-in (`init`, `login`) needs WSLg (Windows 11) to show its browser window, and
Chromium's system libraries once on a fresh Ubuntu (the installer offers this: it lists them with
`python3 -m playwright install-deps --dry-run chromium` and installs only those packages with `sudo apt-get`).

## Commands

| Command | What it does |
|---|---|
| `init` / `login` | Configure / interactive sign-in |
| `list`, `status <desktop>` | Show desktops / one desktop's JSON |
| `start <desktop>` | Start and wait for state `Started` with an IP |
| `stop [--force] <desktop>` | Stop a desktop |
| `rename <name\|id> <new-name> [--restart]` | Rename a desktop; `--restart` stops a running one first and starts it again |
| `extend <desktop>` | Postpone a started desktop's automatic shutdown |
| `ssh <desktop> [-l user] [--bastion] [--no-start] [-- ssh-args]` | Auto-start if needed, then SSH in (a student's desktop: through the bastion) |
| `tunnel <desktop> [local:]port\|local:host:port... [-l user] [--bastion] [--no-start]` | Forward a desktop's ports to this computer's localhost (e.g. PostgreSQL for pgAdmin), over the VPN or the bastion, until Ctrl+C |
| `vpn status [--json]`, `vpn up`, `vpn down` | The tunnel: wg-quick on the checked config (sudo, or the desktop's password prompt), or your NetworkManager connection |
| `vpn config [--apply]` | Download the WireGuard config (same keys); `--apply` restarts a wg-quick tunnel if it changed |
| `vpn reload` | Rotate keys and restart the tunnel (**breaks a working tunnel if misused**; refused for NetworkManager's) |
| `update [--check]`, `version` | Update isardvdi itself from GitHub; show the installed version |
| `deployments` | Deployments you own or co-own |
| `students <deployment>` | A deployment's desktops: student, group, state, IP, id |
| `deployment start\|stop\|extend <deployment>... [--group G]... [-y] [--wait] [--force]` | A whole class at once: every desktop of the deployments (or of a group), after asking |
| `bastion status\|on\|off <deployment>` / `--desktop <desktop>`, `bastion key [file.pub]` | SSH through IsardVDI's bastion: switch it on per deployment, set your profile key |
| `schedule list\|add\|edit\|enable\|disable\|remove\|run`, `schedule test-push` | Start deployments a few minutes before each class (systemd timer); failures pushed to your phone with ntfy |
| `web link HOST`, `web pull`, `web push`, `web extension` | One web session on both of your computers (see below) |
| `web keepalive` | Renew your browser's portal session, so the portal doesn't ask you to sign in again (up to its maximum session time); the tray runs it every 10 min |
| `console <desktop>` / `console <deployment> <student> [--browser\|--rdp] [--clipboard]` | Auto-start if needed, then open the console (SPICE by default) |
| `apikey create [--from-browser] [--days N]` / `status` / `print` / `qr` / `revoke` | Use an API key instead of SAML logins (see below) |
| `forget` | Delete every secret stored on this computer (before leaving a shared one) |
| `media list`, `media status <name\|id>` | Your media and media shared with you, with download progress |
| `media add <name> <https-url>` | Register an ISO/floppy; the server downloads the URL and the command waits for `Downloaded` |
| `media desktop <media> <name> --os <id>` | New desktop booting from a media (SATA disk by default, for Windows Setup) |
| `media installs [filter]` | OS profile ids for `--os` |
| `template list`, `template create <desktop> <name> [--group G]...` | Make a template from a stopped desktop and share it with groups |

IsardVDI cannot take a file upload: `media add` needs a URL the server can download, for example
a presigned link to an S3 bucket (`aws s3 presign s3://bucket/file.iso --expires-in 604800`).

`<desktop>` is an exact UUID or a case-insensitive substring of the desktop name. `status`, `start`,
`stop`, `extend`, `ssh`, `tunnel` and `console` also take a student's desktop as `<deployment> <student>`:

```sh
isardvdi start "ASIX.1" abdellah
isardvdi ssh "ASIX.1" abdellah -- uptime   # a remote command goes after --
```

### Tunnels

`tunnel` reaches a service on a desktop from a program on your computer, without opening it to
the network: the port listens on `127.0.0.1` only, for as long as the command runs.

```sh
isardvdi tunnel athena 15432:5432          # pgAdmin/psql here -> localhost:15432
isardvdi tunnel athena 8080 15432:5432     # several ports at once
isardvdi tunnel athena 15433:172.18.0.2:5432   # a host as the desktop sees it (a container)
isardvdi tunnel "ASIX.1" abdellah 13306:3306   # a student's desktop (through the bastion)
```

### Whole classes

```sh
isardvdi deployment start ASIX2 --group 26-27_ASIX2 --wait   # every ASIX2 deployment, students only
isardvdi deployment extend "ASIX.1"                          # postpone everyone's auto-shutdown
isardvdi deployment stop "ASIX.1"                            # lists what it will stop, then asks
```

A `<deployment>` here picks every deployment whose name contains it, and `--group` keeps the
students whose group name contains it (your own desktop in the deployment is in another group).
The command lists the deployments, the groups and the number of desktops, and asks before
starting or stopping anything (`-y` skips the question; without a terminal, `-y` is required).
See `isardvdi help` for environment variables (`ISARDVDI_START_TIMEOUT`, `SSH_USER`, ...).

## Reaching desktops

Desktops only get an IP if they were started with the **WireGuard** interface. Bring the tunnel up once:

```sh
isardvdi vpn up                     # downloads the config, checks it, asks for your password
isardvdi ssh my-desktop
```

If ping works but `ssh` hangs at the key exchange, large packets are being dropped on the way:
lower the tunnel MTU with `ISARDVDI_VPN_MTU=1280 isardvdi vpn config --apply`.
On WSL this is the default.

### Starting the class before it begins

```sh
isardvdi schedule add aso  --at "tue 15:00" --at "thu 16:00" \
    --deployment "win server 25 Unique SID" --deployment "Windows 11 uniquie SID ASIX2"
isardvdi schedule add sgbd --at "tue 18:30" --deployment "Ubuntu 24 server ASIX.1"
isardvdi schedule add bd   --at "mon 15:00" --at "fri 18:30" --deployment "Ubuntu 24 server ASIX.1"
isardvdi schedule            # what starts when, the next run and how the last one went
```

`--at` is the time the class starts; the desktops are started `--before` minutes earlier (2 by
default). Days are `mon`..`sun` or `dl dt dc dj dv ds dg`, and `"tue,thu 15:00"` sets two at once.
`--group` keeps only the students of a group. `schedule disable aso` pauses one for the holidays
(`enable` brings it back), `schedule edit` changes it (a repeated option replaces the old values),
and `schedule run aso` starts its desktops right now.

Each schedule is a **systemd user timer on this computer**, so the computer must be on, with you
logged in (the API key comes from your keyring), at that time; a missed start is not made up later.
A notification shows how each run went; a start that comes more than 15 minutes late (the computer
was asleep) is skipped, and a failed one is retried for about two minutes. Only Stopped or Failed
desktops are started and IsardVDI ignores a
start of a running one, so the same schedule on a second computer (your laptop) is harmless.

**On your phone:** the notification only shows on this computer's screen, and at class time you are
usually somewhere else. With an [ntfy](https://ntfy.sh) topic, a start that failed (or only partly
worked) is also pushed to your phone, saying what to do. Put the topic in
`~/.config/isardvdi-cli/ntfy.conf` (mode 600) and subscribe to it in the ntfy app:

```sh
echo "NTFY_URL=https://ntfy.sh/$(hostname -s)-isardvdi-$(head -c 15 /dev/urandom | base32 | tr -d = | tr A-Z a-z)" \
    > ~/.config/isardvdi-cli/ntfy.conf && chmod 600 ~/.config/isardvdi-cli/ntfy.conf
isardvdi schedule test-push    # what a failure push looks like
```

The topic name is the only secret on the public ntfy.sh: anyone who knows it can read it, so the
pushes carry only the CLI's own text (no server messages, no names). `NTFY_TOKEN=tk_...` adds an
ntfy access token, for a reserved or self-hosted topic.

### One web session on both computers

IsardVDI keeps one session per user, so signing in to the portal on the laptop logs the PC out, and
the other way round. Both browsers can share the same session instead: the portal doesn't tie a
session to a network address. The laptop reaches the PC over SSH (a Host of `~/.ssh/config`, e.g. the
Cloudflare tunnel), so it does the talking.

```sh
isardvdi web extension                   # once per computer: then Load unpacked in vivaldi://extensions
isardvdi web link me@pc.example --cloudflare   # once, on the laptop: how to reach the PC (writes ~/.ssh/config)
isardvdi web pull                        # on the laptop: the PC browser's session
isardvdi web push                        # on the laptop, after signing in there: send it to the PC...
isardvdi web pull                        # ...and on the PC, take it
```

`web pull` renews the session, checks it's your account (the API key's), and puts it on the
clipboard for 60 seconds, marked so that clipboard histories (KDE's Klipper, Windows' Win+V) don't
keep it. Then click the **IsardVDI session** extension's button, **Use the shared session**: it
installs the session in the browser and empties the clipboard. A bookmarklet can't do this: the
portal's script policy and Vivaldi both block it. The extension only has access to the portal's
address, and to the clipboard when you click it. The session never goes anywhere but your two
computers, over SSH. It still ends at the portal's maximum session time; the keep-alive (above, or
the tray) keeps it alive until then.

### Students' desktops: the bastion

The VPN only reaches your own desktops. A student's desktop is reached through IsardVDI's
**bastion**, an SSH proxy on the internet (`bastion.<portal>`, port 443):

```sh
isardvdi bastion key ~/.ssh/id_ed25519.pub   # once: the key in your portal profile
isardvdi bastion on "Ubuntu 24 server ASIX.1" # every desktop of the deployment
isardvdi ssh "ASIX.1" abdellah
```

The bastion lets in your profile key (you own the deployment), then logs into the desktop through
its VPN card with the **user and password stored in the desktop's settings**, so `-l` doesn't
apply. The desktop must have the WireGuard interface and its VPN card up. Your own desktops use the
VPN; `isardvdi bastion on --desktop <desktop>` and `ssh --bastion` reach them from anywhere too.

### Remote control of a Windows desktop over SSH

On the Windows desktop (elevated PowerShell), once:

```powershell
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
Set-Service sshd -StartupType Automatic; Start-Service sshd
# administrators authenticate with this file, not ~\.ssh\authorized_keys
Add-Content C:\ProgramData\ssh\administrators_authorized_keys '<your public key>'
icacls C:\ProgramData\ssh\administrators_authorized_keys /inheritance:r /grant "Administrators:F" "SYSTEM:F"
```

Then from Linux: `isardvdi ssh <desktop> -l Administrator`. The default shell is `cmd.exe`.

## Files and security

- The API key (acts as you for 90 days) and the cached login token are kept in the **system
  keyring** (GNOME Keyring, KWallet) when there is one, else in `~/.config/isardvdi-cli/apikey` and
  `token`. Older versions' files move into the keyring by themselves. Only a keyring that is already
  running is used, so WSL and servers without one keep using the files (`ISARDVDI_KEYRING=0` forces
  that). A key stored in the keyring can't be read over SSH without a desktop session.
- `~/.config/isardvdi-cli/isard-vpn.conf` holds a WireGuard **private key** (it must stay a file:
  `wg-quick` reads it); `browser-profile/` holds your **Microsoft** sign-in, which reaches your whole
  Microsoft account, not only IsardVDI. The CLI keeps these mode 600/700, refuses files owned by
  another user, and fixes looser permissions when it starts.
- On a shared computer, run `isardvdi forget` when you leave: it deletes the API key (and the
  server's record of it), the token, the VPN config and the Microsoft sign-in.
- IsardVDI accepts only the key it has on record for your account (since November 2026), so
  `isardvdi apikey revoke` stops every copy of the key, and creating a new key anywhere stops the
  old one on all your devices. A rejected key is reported as replaced (`api_key_revoked`): copy the
  current one with `isardvdi apikey pull` instead of creating another. Prefer a shorter `--days` on
  shared machines.
- **What comes from the server is checked before use.** Before `sudo wg-quick` runs the VPN
  config as root, the CLI refuses any setting IsardVDI doesn't send to users (`PostUp` and other
  command hooks, `DNS`, and any network that isn't a private IPv4 network of /16 or smaller or that
  overlaps a network this computer is on, which blocks a disguised default route such as
  `0.0.0.0/1, 128.0.0.0/1` and a takeover of the home router or the LAN's DNS server). The routes
  are remembered the first time; if the server later changes them, you're asked to confirm. IP addresses, viewer URLs and viewer file types
  are validated, and names are stripped of terminal control characters before printing.
- **Consoles share no local devices.** IsardVDI's default RDP file shares your printers, smartcards
  and clipboard with the desktop, and a student controls their own desktop. `console` turns off
  every USB, drive, printer and smartcard redirection, and shares the clipboard only with your
  own desktops (`--clipboard` to share it with a student's, who could then read what you copy).
- `ssh` remembers each desktop's host key under the desktop's id (`HostKeyAlias`), not its VPN IP,
  which IsardVDI reuses. A host key warning therefore means a different machine: don't ignore it.
- Do not store desktop passwords in the IsardVDI portal (descriptions and credentials are plain text).
  The bastion is the exception that needs them: it logs into a desktop with its stored credentials.
- **The bastion is open to the internet.** With it on for a deployment, anyone holding your profile
  key (or a co-owner's), and each student with their own profile key for their own desktop, gets a
  shell on those desktops. Through it, `ssh` checks the bastion's host key only: the desktop's own
  key is checked by the bastion, not by you. Switch it off when the class doesn't need it:
  `isardvdi bastion off <deployment>`. `bastion key` sends only a public key, and refuses a private one.

## Tests

```bash
tests/run.sh            # every test, on this computer
tests/ubuntu-22.04.sh   # the same CLI on Ubuntu 22.04, as WSL runs it (needs Docker)
```

The tests run in a throwaway config dir with fake keys and never contact a server; your config,
API key and VPN files are left alone. If a keyring is running, a few tests store and then delete
an item named `selftest` in it.

## License

[MIT](LICENSE)
