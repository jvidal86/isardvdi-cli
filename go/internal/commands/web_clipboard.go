package commands

// The session on this computer's clipboard for 60 s, kept out of clipboard histories, then
// emptied if it is still there (bash: web_clipboard and lib/secret_clipboard.py). The session is
// never on a command line.
//
// Linux: bash's Qt helper, kept rather than ported to xclip/xsel/wl-copy: xclip and xsel offer
// ONE type per run, so they can't offer the text together with the "x-kde-passwordManagerHint"
// mark that keeps it out of Klipper's history (recent wl-copy has --sensitive for that, Wayland
// only); and something must stay alive to empty the clipboard after 60 s only if it still holds
// the session (the helper forks and does both, on X11 and Wayland).
// WSL (the Linux build there): the Windows clipboard through powershell.exe, as bash does.
// Windows: internal/clipboard (Win32), and a detached copy of this program empties it.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jvidal86/isardvdi-cli/internal/clipboard"
)

const clipboardSeconds = 60

var (
	// The Windows clipboard; tests replace them (never the real clipboard).
	clipSet     = clipboard.Set
	clipClearIf = clipboard.ClearIf
	// webSelf is this program, started again to empty the clipboard later.
	webSelf = os.Executable
)

var errNoClipboard = errors.New("No clipboard to put it on here (a desktop session is needed).")

// inWSL: this Linux build runs inside WSL (the same test as vpnMTU's).
func inWSL(e *Env) bool {
	if e.goos() != "linux" {
		return false
	}
	b, err := os.ReadFile(vpnOSRelease)
	return err == nil && strings.Contains(strings.ToLower(string(b)), "microsoft")
}

// webClipboard puts tkn on the clipboard for clipboardSeconds, out of clipboard history.
func webClipboard(e *Env, tkn string) error {
	if e.goos() == "windows" {
		return winClipboard(e, tkn)
	}
	if inWSL(e) {
		if ps, err := e.lookPath("powershell.exe"); err == nil {
			return wslClipboard(e, ps, tkn)
		}
	}
	return qtClipboard(e, tkn)
}

// winClipboard: set it here, so a failure is reported; a detached copy of this program empties
// it later, knowing only the clipboard's sequence number (never the session).
func winClipboard(e *Env, tkn string) error {
	seq, err := clipSet(tkn)
	if err != nil {
		return fmt.Errorf("Couldn't put the session on the clipboard: %v", err)
	}
	self, err := webSelf()
	if err == nil {
		c := exec.Command(self, "web", "clipboard-clear", strconv.FormatUint(uint64(seq), 10))
		clipboard.Detach(c)
		err = e.startDetached(c)
	}
	if err != nil {
		clipClearIf(seq) // it must not stay there for good
		return fmt.Errorf("Couldn't start the program that empties the clipboard later (%v): the session was not left on it.", err)
	}
	return nil
}

// webClipboardClear (internal, Windows): waits, then empties the clipboard if nothing else was
// copied since 'web pull' put the session there (its sequence number is unchanged).
func webClipboardClear(e *Env, args []string) error {
	if len(args) != 1 {
		return errors.New("Usage: isardvdi web clipboard-clear SEQUENCE (it's started by 'isardvdi web pull')")
	}
	seq, err := strconv.ParseUint(args[0], 10, 32)
	if err != nil {
		return errors.New("Usage: isardvdi web clipboard-clear SEQUENCE (it's started by 'isardvdi web pull')")
	}
	if e.goos() != "windows" {
		return errors.New("'web clipboard-clear' is for Windows only.")
	}
	e.sleep(clipboardSeconds * time.Second)
	_, err = clipClearIf(uint32(seq))
	return err
}

// wslClipboardPS is bash's PowerShell code: the token on stdin, never on a command line; -STA:
// the clipboard needs it.
const wslClipboardPS = `$t=[Console]::In.ReadLine(); Add-Type -AssemblyName System.Windows.Forms;
$d=New-Object System.Windows.Forms.DataObject; $d.SetText($t);
$z=New-Object System.IO.MemoryStream(,[byte[]](0,0,0,0));
$d.SetData("ExcludeClipboardContentFromMonitorProcessing",$z); $d.SetData("CanIncludeInClipboardHistory",$z); $d.SetData("CanUploadToCloudClipboard",$z);
[System.Windows.Forms.Clipboard]::SetDataObject($d,$true); Start-Sleep -Seconds 60;
if ([System.Windows.Forms.Clipboard]::GetText() -eq $t) { [System.Windows.Forms.Clipboard]::Clear() }`

// wslClipboard: the Windows clipboard from WSL. PowerShell runs on its own (it waits 60 s); the
// token reaches it through a pipe that already holds it, so nothing depends on this program
// staying alive to write it.
func wslClipboard(e *Env, ps, tkn string) error {
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer r.Close()
	_, err = w.WriteString(tkn + "\n")
	w.Close()
	if err != nil {
		return err
	}
	c := exec.Command(ps, "-NoProfile", "-NonInteractive", "-STA", "-Command", wslClipboardPS)
	c.Stdin = r
	clipboard.Detach(c)
	if err := e.startDetached(c); err != nil {
		return errNoClipboard
	}
	return nil
}

// clipboardHelper is bash's lib/secret_clipboard.py, installed next to sso_login.py.
func clipboardHelper(e *Env) (string, error) {
	h, err := qrHelper(e)
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(h), "secret_clipboard.py"), nil
}

// qtClipboard runs the helper (Qt, X11 or Wayland): it forks and returns at once.
func qtClipboard(e *Env, tkn string) error {
	helper, err := clipboardHelper(e)
	if err != nil {
		return errNoClipboard
	}
	if _, err := os.Stat(helper); err != nil {
		// A Go-only install has no bash helpers.
		return fmt.Errorf("No clipboard helper here (%s, installed with the bash version). Use: isardvdi web pull --print | <your clipboard tool>", helper)
	}
	if err := checkHelper(helper); err != nil {
		return err
	}
	py, err := e.lookPath("python3")
	if err != nil {
		return errNoClipboard
	}
	c := exec.Command(py, "-I", helper, "--seconds", strconv.Itoa(clipboardSeconds))
	c.Stdin, c.Stderr = strings.NewReader(tkn+"\n"), e.Err
	if e.run(c) != nil {
		return errNoClipboard
	}
	return nil
}
