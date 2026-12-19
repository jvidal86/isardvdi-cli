package commands

// 'web extension' (bash: web_extension) writes the "IsardVDI session" browser extension
// (Chromium: Vivaldi, Chrome, Edge) for this portal. Its button installs a pulled session through
// the browser's cookie API (a page's script policy can't block that, unlike a bookmarklet), then
// empties the clipboard; a second button copies this browser's session for 'web push'. Same
// files as bash, byte for byte.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/jvidal86/isardvdi-cli/internal/config"
	"github.com/jvidal86/isardvdi-cli/internal/sanitize"
)

// extHostRe: the portal's host[:port], the only thing of ours that goes into the extension's
// script and manifest (inside quotes): no quote, backslash or slash can get in.
var extHostRe = regexp.MustCompile(`^[A-Za-z0-9.-]+(:[0-9]+)?$`)

const extPopupHTML = `<!doctype html>
<meta charset="utf-8">
<style>
  body { font: 13px system-ui, sans-serif; margin: 12px; width: 260px; }
  button { display: block; width: 100%; margin: 6px 0; padding: 7px; font: inherit; cursor: pointer; }
  #status { margin-top: 8px; color: #555; min-height: 2.6em; }
</style>
<b>IsardVDI session</b>
<button id="use">Use the shared session</button>
<button id="copy">Copy this browser's session</button>
<div id="status"></div>
<script src="popup.js"></script>
`

// extPopupJS follows the line "const PORTAL = 'https://HOST';".
const extPopupJS = `const status = (t) => { document.getElementById('status').textContent = t; };
const claims = (t) => {
  try { return JSON.parse(atob(t.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'))); } catch { return null; }
};
// A portal session: a login token, not an API key, not expired.
const valid = (t) => {
  const c = /^[\w-]+\.[\w-]+\.[\w-]+$/.test(t) && claims(t);
  return c && (c.type || 'login') === 'login' && c.session_id !== 'api-key' && c.exp * 1000 > Date.now() ? c : null;
};
const hhmm = (s) => new Date(s * 1000).toTimeString().slice(0, 5);

document.getElementById('use').onclick = async () => {
  let t = '';
  try { t = (await navigator.clipboard.readText()).trim(); } catch (e) { status('Can\'t read the clipboard: ' + e.message); return; }
  const c = valid(t);
  if (!c) { status('No IsardVDI session on the clipboard. Run: isardvdi web pull'); return; }
  await chrome.cookies.set({ url: PORTAL + '/', name: 'isardvdi_session', value: t, path: '/', secure: true, sameSite: 'strict' });
  try { await navigator.clipboard.writeText(''); } catch {}  // don't leave it on the clipboard
  const [tab] = await chrome.tabs.query({ url: PORTAL + '/*' });
  if (tab) await chrome.tabs.update(tab.id, { url: PORTAL + '/desktops', active: true });
  else await chrome.tabs.create({ url: PORTAL + '/desktops' });
  status('Signed in as ' + ((c.data && c.data.name) || 'you') + ', session until ' + hhmm(c.exp) + ' (renewable).');
};

document.getElementById('copy').onclick = async () => {
  const c = await chrome.cookies.get({ url: PORTAL + '/', name: 'isardvdi_session' })
         || await chrome.cookies.get({ url: PORTAL + '/', name: 'authorization' });
  if (!c || !claims(c.value)) { status('No IsardVDI session in this browser: sign in to the portal first.'); return; }
  await navigator.clipboard.writeText(c.value);
  status('Copied. Now run: isardvdi web push (and paste it if asked). Copy something else afterwards.');
};
`

// extManifest is manifest.json, in bash's (jq's) key order.
type extManifest struct {
	ManifestVersion int      `json:"manifest_version"`
	Name            string   `json:"name"`
	Version         string   `json:"version"`
	Description     string   `json:"description"`
	Permissions     []string `json:"permissions"`
	HostPermissions []string `json:"host_permissions"`
	Action          struct {
		DefaultPopup string `json:"default_popup"`
		DefaultTitle string `json:"default_title"`
	} `json:"action"`
}

// extFiles are the extension's files for the portal at host.
func extFiles(host string) (map[string][]byte, error) {
	m := extManifest{ManifestVersion: 3, Name: "IsardVDI session", Version: "1.0",
		Description:     "Use the IsardVDI web session of your other computer (isardvdi web pull), or copy this one (isardvdi web push).",
		Permissions:     []string{"cookies", "clipboardRead", "clipboardWrite", "tabs"},
		HostPermissions: []string{"https://" + host + "/*"}}
	m.Action.DefaultPopup, m.Action.DefaultTitle = "popup.html", "IsardVDI session"
	var manifest bytes.Buffer
	enc := json.NewEncoder(&manifest)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	return map[string][]byte{
		"manifest.json": manifest.Bytes(),
		"popup.html":    []byte(extPopupHTML),
		"popup.js":      []byte("const PORTAL = 'https://" + host + "';\n" + extPopupJS),
	}, nil
}

// extDefaultDir: Linux ${XDG_DATA_HOME:-~/.local/share}/isardvdi-cli/browser-extension. Windows:
// the user's folder, where a browser's "Load unpacked" finds it. WSL: the Windows user's folder
// too (the browser runs on Windows and must see it), as bash does.
func extDefaultDir(e *Env) (string, error) {
	if e.goos() == "windows" {
		home, err := e.home()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, "isardvdi-session-extension"), nil
	}
	if inWSL(e) {
		if d := wslWindowsHome(e); d != "" {
			return filepath.Join(d, "isardvdi-session-extension"), nil
		}
	}
	data := e.Getenv("XDG_DATA_HOME")
	if data == "" {
		home, err := e.home()
		if err != nil {
			return "", err
		}
		data = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(data, "isardvdi-cli", "browser-extension"), nil
}

var winHomeRe = regexp.MustCompile(`^[A-Za-z]:\\[^\x00-\x1f"%]*$`)

// wslWindowsHome is the Windows user's folder as a WSL path ("" if it can't be found).
func wslWindowsHome(e *Env) string {
	cmd, err := e.lookPath("cmd.exe")
	if err != nil {
		return ""
	}
	wslpath, err := e.lookPath("wslpath")
	if err != nil {
		return ""
	}
	out1, out2 := &limitedBuffer{max: 4096}, &limitedBuffer{max: 4096}
	c := exec.Command(cmd, "/c", "echo %USERPROFILE%")
	c.Stdout = out1
	if e.run(c) != nil {
		return ""
	}
	win := strings.TrimSpace(out1.String())
	if !winHomeRe.MatchString(win) {
		return ""
	}
	c = exec.Command(wslpath, win)
	c.Stdout = out2
	if e.run(c) != nil {
		return ""
	}
	d := strings.TrimSpace(out2.String())
	if !strings.HasPrefix(d, "/") {
		return ""
	}
	return d
}

// webExtension writes the extension into DIR (or the default folder).
func webExtension(e *Env, args []string) error {
	if len(args) > 1 {
		return errors.New("Usage: isardvdi web extension [DIR]")
	}
	c, err := e.Config()
	if err != nil {
		return err
	}
	host := strings.TrimPrefix(c.URL, "https://")
	host, _, _ = strings.Cut(host, "/")
	if !extHostRe.MatchString(host) {
		return fmt.Errorf("Unusual portal address: %s", sanitize.Clean(c.URL))
	}
	dir := ""
	if len(args) == 1 {
		dir = e.expandHome(args[0])
	} else if dir, err = extDefaultDir(e); err != nil {
		return err
	}
	if fi, err := os.Lstat(dir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("Refusing to write into %s: it is a symlink.", sanitize.Clean(dir))
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	files, err := extFiles(host)
	if err != nil {
		return err
	}
	for _, name := range []string{"manifest.json", "popup.html", "popup.js"} {
		// Atomic: an existing file (or a link put in its place) is replaced, never written through.
		if err := config.WriteFile(filepath.Join(dir, name), files[name]); err != nil {
			return err
		}
	}
	fmt.Fprintf(e.Out, "Wrote the 'IsardVDI session' extension to: %s\n", dir)
	fmt.Fprintln(e.Out, "Load it once: open vivaldi://extensions (or chrome:// / edge://), switch on Developer mode,")
	fmt.Fprintln(e.Out, "click 'Load unpacked' and pick that folder. Then pin its button to the toolbar.")
	return nil
}
