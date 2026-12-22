package commands

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jvidal86/isardvdi-cli/internal/api"
	"github.com/jvidal86/isardvdi-cli/internal/config"
	"github.com/jvidal86/isardvdi-cli/internal/dpapi"
	"github.com/jvidal86/isardvdi-cli/internal/fsperm"
	"github.com/jvidal86/isardvdi-cli/internal/jsonx"
	"github.com/jvidal86/isardvdi-cli/internal/sanitize"
)

// rdpProtect encrypts the guest password for mstsc (DPAPI); tests replace it.
var rdpProtect = dpapi.ProtectPassword

// Viewer writes a desktop's SPICE connection file (.vv) and prints its path. The file holds a
// one-time console password: it is private (mode 600), written atomically, never printed.
func Viewer(e *Env, args []string) error {
	if len(args) < 1 || len(args) > 2 {
		return errors.New("Usage: isardvdi viewer <name|id> [FILE.vv]")
	}
	t, err := e.resolveTarget(args[:1])
	if err != nil {
		return err
	}
	id := t.ID
	// Not the shared temp folder: another user could plant a file or link at a predictable name.
	out := filepath.Join(e.secretRuntimeDir(), "isard-"+id+".vv")
	if len(args) == 2 {
		out = args[1]
	}
	if fi, err := os.Lstat(out); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("Refusing to write %s: it is a symlink.", sanitize.Clean(out))
	}
	note, err := fsperm.Private(out)
	if err != nil {
		return err
	}
	if note != "" {
		e.Notef("%s", note)
	}
	c, err := e.API()
	if err != nil {
		return err
	}
	for _, path := range []string{"/api/v4/item/desktop/" + id + "/get-viewer/file-spice", "/api/v3/desktop/" + id + "/viewer/file-spice"} {
		body, err := c.Call("GET", path, nil)
		if err != nil {
			e.Notef("%v", err)
			continue
		}
		if e.Getenv("ISARDVDI_DEBUG") != "" {
			s := string(body)
			if len(s) > 24 {
				s = s[:24]
			}
			e.Notef("%s: %s…", path, sanitize.Clean(s))
		}
		vv := ""
		if strings.HasPrefix(string(body), "[virt-viewer]") {
			vv = string(body) // the file itself
		} else if v, err := jsonx.Parse(body); err == nil {
			if m, ok := v.(*jsonx.Object); ok {
				if s, ok := m.Get("content").(string); ok {
					vv = s
				}
			}
		}
		if vv != "" {
			// Same filtering as console: the desktop may be a student's (no USB or smartcard).
			if err := config.WriteFile(out, []byte(hardenVV(vv))); err != nil {
				return err
			}
			fmt.Fprintln(e.Out, out)
			return nil
		}
	}
	return fmt.Errorf("Could not get the SPICE file for %s (is the desktop started?)", id)
}

// Viewer files come from the server, and IsardVDI's defaults share local devices with the guest
// (RDP: printers, smartcards, clipboard). The guest may be controlled by someone else (a
// student), so these filters turn every device redirection off.

var (
	rdpLineRe    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9 ]*:[isb]:`)
	rdpRedirRe   = regexp.MustCompile(`(?i)^(redirect[a-z]+|[a-z]*storedirect|audiocapturemode)[[:space:]]*:`)
	vvDeviceRe   = regexp.MustCompile(`(?i)^[[:space:]]*(enable-usbredir|enable-usb-autoshare|usb-filter|enable-smartcard)[[:space:]]*=`)
	rdpPassRe    = regexp.MustCompile(`(?i)^password( 51)?:[sb]:`)
	browserURLRe = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[^\s\p{Cc}"\\]*)?$`)
)

// rdpLines splits server text into lines as bash's $(...) + printf '%s\n' does: trailing newlines
// dropped, CR stripped.
func rdpLines(s string) []string {
	s = strings.TrimRight(s, "\r\n")
	l := strings.Split(s, "\n")
	for i := range l {
		l[i] = strings.TrimSuffix(l[i], "\r")
	}
	return l
}

// hardenRDP keeps only "name:type:value" lines (FreeRDP also takes command-line options such as
// /drive:... from the file), drops every redirection the server set and adds its own: nothing
// shared, the clipboard only if clipboard.
func hardenRDP(content string, clipboard bool) []string {
	var out []string
	for _, l := range rdpLines(content) {
		if rdpLineRe.MatchString(l) && !rdpRedirRe.MatchString(l) {
			out = append(out, l)
		}
	}
	clip := "0"
	if clipboard {
		clip = "1"
	}
	return append(out, "redirectprinters:i:0", "redirectcomports:i:0", "redirectsmartcards:i:0",
		"redirectposdevices:i:0", "redirectdrives:i:0", "redirectlocation:i:0", "redirectwebauthn:i:0",
		"drivestoredirect:s:", "devicestoredirect:s:", "usbdevicestoredirect:s:", "camerastoredirect:s:",
		"audiocapturemode:i:0", "redirectclipboard:i:"+clip)
}

// hardenVV turns USB redirection, USB auto-share and smartcards off. SPICE files can't control
// the clipboard; the caller does (remote-viewer's settings).
func hardenVV(content string) string {
	var b strings.Builder
	for _, l := range rdpLines(content) {
		if vvDeviceRe.MatchString(l) {
			continue
		}
		b.WriteString(l + "\n")
		if strings.HasPrefix(l, "[virt-viewer]") {
			b.WriteString("enable-usbredir=0\nenable-usb-autoshare=0\nenable-smartcard=0\n")
		}
	}
	return b.String()
}

// mstscRDP adapts a hardened .rdp file for mstsc, which ignores a plain "password:s:" (it only
// reads a password encrypted for this Windows user, "password 51:b:"). The plain password is
// encrypted with DPAPI so it never goes on a command line or into Credential Manager; if that
// fails, it is left out and mstsc asks for it. CRLF, as Windows writes .rdp files.
func (e *Env) mstscRDP(in []string) string {
	var out []string
	pw := ""
	for _, l := range in {
		if rdpPassRe.MatchString(l) {
			if strings.HasPrefix(strings.ToLower(l), "password:s:") {
				pw = l[len("password:s:"):]
			}
			continue
		}
		out = append(out, l)
	}
	if pw != "" {
		blob, err := rdpProtect(pw)
		if err == nil && blob != "" {
			out = append(out, "password 51:b:"+blob)
		} else {
			e.Notef("Could not hand the desktop's password to mstsc (%v): type it when mstsc asks (it is in the desktop's settings in the portal).", err)
		}
	}
	return strings.Join(out, "\r\n") + "\r\n"
}

const consoleUsage = "Usage: isardvdi console <desktop> | <deployment> <student> [--browser|--rdp] [--clipboard] [--no-start]"

// Console opens a desktop's console: SPICE in remote-viewer, noVNC in the browser, or RDP
// through IsardVDI's gateway.
func Console(e *Env, args []string) error {
	noStart, clipFlag := false, false
	kind := "file-spice"
	var pos []string
	for _, a := range args {
		switch {
		case a == "--no-start":
			noStart = true
		case a == "--browser":
			kind = "browser-vnc"
		case a == "--rdp":
			kind = "file-rdpgw"
		case a == "--clipboard":
			clipFlag = true
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("Unknown flag: %s", sanitize.Clean(a))
		default:
			pos = append(pos, a)
		}
	}
	t, err := e.resolveTarget(pos)
	if errors.Is(err, errUsage) {
		return errors.New(consoleUsage)
	}
	if err != nil {
		return err
	}
	id := t.ID
	// Someone else's desktop (a student's) is controlled by its user, who could read whatever
	// you copy while the console is open: share the clipboard only with your own, unless asked.
	clipboard := clipFlag || t.Own
	timeout, err := e.startTimeout()
	if err != nil {
		return err
	}
	c, err := e.API()
	if err != nil {
		return err
	}
	if kind == "file-rdpgw" {
		// The RDP gateway connects to the guest's IP, which only exists on the WireGuard
		// interface: checked before starting anything (a stopped desktop lists its interfaces too).
		body, err := c.Call("GET", "/api/v4/item/desktop/"+id+"/get-info", nil)
		if err != nil {
			return err
		}
		if !hasWireguard(body) {
			return errors.New("This desktop has no WireGuard interface, which RDP needs. Add 'Wireguard VPN' to its\n" +
				"networks in the web UI (desktop → Edit → Hardware), or use the SPICE console (without --rdp).")
		}
	}
	_, err = e.ensureStarted(t, timeout, noStart, false)
	if errors.Is(err, errStartTimeout) {
		return fmt.Errorf("Timed out after %d s waiting for %s to be Started", int(timeout.Seconds()), id)
	}
	if err != nil {
		return err
	}
	if kind == "file-rdpgw" {
		// From the deployment's list for a student's desktop: get-info has no IP for it.
		if _, err := e.waitStarted(t, timeout, true); errors.Is(err, errStartTimeout) {
			return fmt.Errorf("Timed out after %d s waiting for the guest IP (is the guest OS up?)", int(timeout.Seconds()))
		} else if err != nil {
			return err
		}
	}
	// Right after a start the viewer data can lag a few seconds behind the state.
	var body []byte
	rdpDeadline := e.Now().Add(timeout)
	waiting := false // for RDP: said once, and not counted among the failed tries
	for failed := 0; ; {
		body, err = c.Call("GET", "/api/v4/item/desktop/"+id+"/get-viewer/"+kind, nil)
		if err == nil {
			break
		}
		// rdp_not_ready: the portal confirms the guest's RDP service a while after Windows has
		// booted (and never if Remote Desktop is off inside it): wait for it, up to the start timeout.
		if api.ErrorCode(err) == "rdp_not_ready" {
			if !e.Now().Before(rdpDeadline) {
				return fmt.Errorf("The portal hasn't confirmed the desktop's RDP service within %d s. Is Remote Desktop on\n"+
					"inside Windows (Settings → System → Remote Desktop)? The SPICE console works without it (no --rdp).",
					int(timeout.Seconds()))
			}
			if !waiting {
				waiting = true
				e.Notef("Waiting for the desktop's RDP service (Windows is still starting; up to %d s)...", int(timeout.Seconds()))
			}
			e.sleep(5 * time.Second)
			continue
		}
		if failed++; failed >= 10 {
			break
		}
		e.sleep(2 * time.Second)
	}
	if err != nil {
		return err
	}
	v, _ := jsonx.Parse(body)
	viewer, ok := v.(*jsonx.Object)
	if !ok {
		return errors.New("Unexpected answer from the server (viewer).")
	}
	if viewer.Get("kind") == "browser" {
		return e.openBrowserViewer(viewer, c.BaseURL)
	}
	ext := jsonx.String(viewer.Get("ext"))
	if !(kind == "file-spice" && ext == "vv" || kind == "file-rdpgw" && ext == "rdp") {
		return fmt.Errorf("Unexpected viewer file type from the server: %s", sanitize.Clean(ext))
	}
	content, _ := viewer.Get("content").(string)

	// Find the program first: nothing is written if there is nothing to open it with.
	var argv []string
	var env []string
	if ext == "vv" {
		rv, err := e.findRemoteViewer()
		if err != nil {
			return err
		}
		argv = []string{rv, "--spice-disable-usbredir"}
	} else {
		if argv, err = e.rdpClient(clipboard); err != nil {
			return err
		}
	}

	// The file holds connection secrets (SPICE password; RDP gateway token and the guest's
	// credentials): keep it in a private folder and delete it when the viewer exits.
	base := e.secretRuntimeDir()
	if err := os.MkdirAll(base, 0o700); err != nil {
		return err
	}
	sweepConsoleDirs(base, e.Now())
	dir, err := os.MkdirTemp(base, "isardvdi-console-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "console."+ext)
	var data string
	if ext == "vv" {
		data = hardenVV(content)
	} else if e.goos() == "windows" {
		data = e.mstscRDP(hardenRDP(content, clipboard))
	} else {
		data = strings.Join(hardenRDP(content, clipboard), "\n") + "\n"
	}
	if err := config.WriteFile(file, []byte(data)); err != nil {
		return err
	}
	if !clipboard {
		e.Notef("Clipboard sharing is off for this desktop (not yours). Use --clipboard to enable it.")
	}
	if ext == "vv" {
		if !clipboard {
			// remote-viewer has no flag for this, only its settings file: use a private one.
			// GLib reads XDG_CONFIG_HOME on Windows too.
			vconf := filepath.Join(dir, "config")
			if err := config.WriteFile(filepath.Join(vconf, "virt-viewer", "settings"), []byte("[virt-viewer]\nshare-clipboard=false\n")); err != nil {
				return err
			}
			env = childEnv("XDG_CONFIG_HOME=" + vconf)
		}
		e.Notef("Opening SPICE console (close the window to return)...")
		argv = append(argv, file)
	} else {
		e.Notef("Opening RDP with %s (close the window to return)...", filepath.Base(argv[0]))
		argv = rdpArgs(argv, file)
	}
	// The viewer's own exit status doesn't matter (closing the window is the normal end), unless
	// it was stopped by Ctrl-C: then 130, as bash (killed by SIGINT) ends.
	err = childStatus(e.runChild(&exec.Cmd{Path: argv[0], Args: argv, Env: env}))
	var xe *ExitError
	if errors.As(err, &xe) && xe.Code == 130 {
		return err
	}
	return nil
}

// rdpArgs puts the file into the client's command line: after the program for FreeRDP and
// mstsc, after -c for Remmina.
func rdpArgs(argv []string, file string) []string {
	out := []string{argv[0]}
	if len(argv) > 1 && argv[1] == "-c" {
		return append(out, "-c", file)
	}
	out = append(out, file)
	return append(out, argv[1:]...)
}

// rdpClient is the RDP program and its flags (the file goes in by rdpArgs). FreeRDP reads the
// gateway, its token and the guest credentials from the file and runs in the foreground so you
// can answer its certificate prompt.
func (e *Env) rdpClient(clipboard bool) ([]string, error) {
	if e.goos() == "windows" {
		var fb []string
		for _, d := range e.winSystemDirs() {
			fb = append(fb, filepath.Join(d, "mstsc.exe"))
		}
		if p, ok := e.findProgramOr("mstsc", fb...); ok {
			return []string{p}, nil
		}
		return nil, errors.New("mstsc.exe (Remote Desktop Connection) not found.")
	}
	for _, n := range []string{"xfreerdp3", "sdl-freerdp3", "xfreerdp", "sdl-freerdp"} {
		if p, err := e.lookPath(n); err == nil {
			clip := "/clipboard"
			if !clipboard {
				clip = "-clipboard"
			}
			return []string{p, "+dynamic-resolution", clip}, nil
		}
	}
	if p, err := e.lookPath("remmina"); err == nil {
		return []string{p, "-c"}, nil
	}
	return nil, errors.New("No RDP client found. Install one with: sudo apt install freerdp3-x11")
}

// findRemoteViewer: remote-viewer (virt-viewer); on Windows also where its installer puts it.
func (e *Env) findRemoteViewer() (string, error) {
	if e.goos() != "windows" {
		if p, err := e.lookPath("remote-viewer"); err == nil {
			return p, nil
		}
		return "", errors.New("Missing dependency: remote-viewer (install virt-viewer)")
	}
	var fb []string
	for _, v := range []string{"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"} {
		if pf := e.Getenv(v); pf != "" {
			m, _ := filepath.Glob(filepath.Join(pf, "VirtViewer*", "bin", "remote-viewer.exe"))
			// The newest first: an older one bundles an older GLib, which may not read the
			// private settings (XDG_CONFIG_HOME) that turn the clipboard off.
			sort.SliceStable(m, func(i, j int) bool { return versionLess(m[j], m[i]) })
			fb = append(fb, m...)
		}
	}
	if p, ok := e.findProgramOr("remote-viewer", fb...); ok {
		return p, nil
	}
	return "", errors.New("remote-viewer.exe not found. Install virt-viewer for Windows\n" +
		"(https://virt-manager.org/download.html), or use: isardvdi console --browser ...")
}

var versionNumRe = regexp.MustCompile(`[0-9]+`)

// versionLess compares the numbers in two paths in order ("v7.0" < "v11.0").
func versionLess(a, b string) bool {
	x, y := versionNumRe.FindAllString(a, -1), versionNumRe.FindAllString(b, -1)
	for i := 0; i < len(x) && i < len(y); i++ {
		if len(x[i]) != len(y[i]) {
			return len(strings.TrimLeft(x[i], "0")) < len(strings.TrimLeft(y[i], "0"))
		}
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return len(x) < len(y)
}

func hasWireguard(info []byte) bool {
	v, _ := jsonx.Parse(info)
	m, ok := v.(*jsonx.Object)
	if !ok {
		return false
	}
	// A list (apiv4's get-info, what bash's jq reads); an object keyed by interface is accepted too.
	var l []any
	switch x := m.Get("interfaces").(type) {
	case []any:
		l = x
	case *jsonx.Object:
		for _, k := range x.Keys() {
			if k == "wireguard" {
				return true
			}
			l = append(l, x.Get(k))
		}
	}
	for _, it := range l {
		if o, ok := it.(*jsonx.Object); ok && o.Get("id") == "wireguard" {
			return true
		}
	}
	return false
}

// uriEscape is jq's @uri: everything but A-Z a-z 0-9 - _ . ~ percent-encoded.
func uriEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("-_.~", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

var cookieParamRe = regexp.MustCompile(`[?&]cookie=`)

// openBrowserViewer opens noVNC in the default browser. noVNC accepts the viewer data as
// ?cookie=; the websocket still authenticates with the browser's own IsardVDI session cookie,
// so you must be logged in to the portal there.
func (e *Env) openBrowserViewer(viewer *jsonx.Object, portal string) error {
	u := jsonx.String(jsonx.Or(viewer.Get("viewer"), ""))
	if !cookieParamRe.MatchString(u) {
		u += "?cookie=" + uriEscape(jsonx.String(jsonx.Or(viewer.Get("cookie"), "")))
	}
	// The opener launches whatever handles the URL's scheme, and rundll32 parses its own
	// command line: accept only plain https URLs, no quotes or backslashes.
	if !browserURLRe.MatchString(u) {
		return errors.New("Refusing the viewer URL from the server (not an https URL).")
	}
	var argv []string
	if e.goos() == "windows" {
		// Not "cmd /c start": cmd.exe would parse the URL (& | ^ ...). url.dll's handler opens
		// it in the default browser.
		rundll := filepath.Join(e.winSystemDirs()[1], "rundll32.exe")
		argv = []string{rundll, "url.dll,FileProtocolHandler", u}
	} else {
		p, err := e.lookPath("xdg-open")
		if err != nil {
			return errors.New("Missing dependency: xdg-open (xdg-utils)")
		}
		argv = []string{p, u}
	}
	e.Notef("Opening the browser viewer (you must be logged in to %s in that browser)...", portal)
	return e.startDetached(&exec.Cmd{Path: argv[0], Args: argv})
}

func init() {
	register(Spec{Name: "viewer", Aliases: []string{"spice"}, Order: HelpOrder("viewer"), Run: Viewer,
		Help: `viewer <name|id> [FILE.vv]
    Save the SPICE connection file of a started desktop (mode 600, one-time password inside)
    and print its path. Open it with remote-viewer (virt-viewer; on Windows, virt-viewer for
    Windows). Default place: XDG_RUNTIME_DIR (Windows: %LOCALAPPDATA%\isardvdi-cli).`})
	register(Spec{Name: "console", Order: HelpOrder("console"), Run: Console,
		Help: `console <desktop> | <deployment> <student> [--browser|--rdp] [--clipboard] [--no-start]
    Open a desktop's console, auto-starting it if needed. Works for your students' desktops
    too. Default: SPICE in remote-viewer (virt-viewer). --browser: noVNC in your web browser
    (needs you logged in to the portal there). --rdp: RDP through IsardVDI's gateway with
    FreeRDP (freerdp3-x11) or Remmina; on Windows with Remote Desktop (mstsc). The desktop
    needs RDP enabled and its WireGuard interface. USB devices, drives, printers and
    smartcards are never shared with the desktop. The clipboard is shared only with your own
    desktops; --clipboard shares it with a student's too (they could then read what you copy).`})
}

// sweepConsoleDirs deletes console folders older than 10 minutes: a console whose terminal
// window was closed is killed before it can delete its own (the viewer read the file at start).
func sweepConsoleDirs(base string, now time.Time) {
	m, _ := filepath.Glob(filepath.Join(base, "isardvdi-console-*"))
	for _, d := range m {
		if fi, err := os.Lstat(d); err == nil && fi.IsDir() && now.Sub(fi.ModTime()) > 10*time.Minute {
			os.RemoveAll(d)
		}
	}
}
