Command-line control of [IsardVDI](https://www.isardvdi.com) virtual desktops: Microsoft sign-in,
start/stop, WireGuard VPN, SSH, consoles, class schedules. Same commands on Linux and Windows.

## Install

**Windows** (PowerShell, no administrator needed):

```powershell
irm https://raw.githubusercontent.com/jvidal86/isardvdi-cli/main/install.ps1 | iex
```

**Linux** (Debian/Ubuntu, asks before installing anything it needs):

```sh
curl -fsSL https://raw.githubusercontent.com/jvidal86/isardvdi-cli/main/install.sh | sh
```

Then, in a new terminal: `isardvdi init`. Later: `isardvdi update`.

## Good to know (Windows)

- The program is not signed yet, so your antivirus or Windows SmartScreen may warn about it the
  first time.
- Sign in with your own IsardVDI account.
- `isardvdi vpn up` needs administrator rights (Windows asks) and
  [WireGuard for Windows](https://www.wireguard.com/install/). Everything else works without them.
- The SPICE console needs [virt-viewer](https://virt-manager.org/download.html).

## Files

| File | For |
|---|---|
| `isardvdi-windows-amd64.exe` | Windows, most PCs (the installer picks the right one) |
| `isardvdi-windows-arm64.exe` | Windows on ARM |
| `isardvdi-windows-386.exe` | 32-bit Windows |
| `isardvdi-linux-amd64`, `isardvdi-linux-arm64` | Linux, a single program without the helpers `install.sh` adds |
| `SHA256SUMS` | checksums; the Windows installer and the programs' `isardvdi update` check against it |

Full guide: [README](https://github.com/jvidal86/isardvdi-cli#readme).
