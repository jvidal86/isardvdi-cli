package commands

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

const cnVV = "[virt-viewer]\ntype=spice\nhost=h\npassword=p\nenable-smartcard=1\nenable-usb-autoshare=1\nusb-filter=-1,-1,-1,-1,1\ndelete-this-file=1"

// IsardVDI's default .rdp custom block plus the fixed part (gateway, token, guest credentials).
const cnRDP = "full address:s:10.2.0.9\r\ngatewayhostname:s:gw.example.cat:443\r\ngatewayaccesstoken:s:TOKEN\r\n" +
	"username:s:isard\r\npassword:s:pa ss:w\r\nredirectprinters:i:1\r\nredirectcomports:i:0\r\nredirectsmartcards:i:1\r\n" +
	"redirectclipboard:i:1\r\ndrivestoredirect:s:*\r\nusbdevicestoredirect:s:*\r\naudiocapturemode:i:1\r\nsmart sizing:i:1\r\n" +
	"/drive:home,/home/x\r\n+home-drive\r\nuse redirection server name:i:0\r\naudiomode:i: value:0\r\n"

func TestHardenVV(t *testing.T) {
	out := hardenVV(cnVV + "\n")
	if regexp.MustCompile(`(?m)^(enable-smartcard|enable-usb-autoshare|enable-usbredir)=1|^usb-filter`).MatchString(out) {
		t.Errorf("device sharing survives:\n%s", out)
	}
	l := strings.Split(out, "\n")
	if l[1] != "enable-usbredir=0" || !strings.Contains(out, "\npassword=p\n") || !strings.HasSuffix(out, "delete-this-file=1\n") {
		t.Errorf("layout:\n%s", out)
	}
	if hardenVV("[virt-viewer]\r\n  Enable-Smartcard = 1\r\n") != "[virt-viewer]\nenable-usbredir=0\nenable-usb-autoshare=0\nenable-smartcard=0\n" {
		t.Errorf("case/space/CRLF: %q", hardenVV("[virt-viewer]\r\n  Enable-Smartcard = 1\r\n"))
	}
}

func TestHardenRDP(t *testing.T) {
	out := strings.Join(hardenRDP(cnRDP, false), "\n") + "\n"
	if regexp.MustCompile(`(?m)^(redirect[a-z]+:i:1|[a-z]*storedirect:s:.+|audiocapturemode:i:1)$`).MatchString(out) {
		t.Errorf("a redirection survives:\n%s", out)
	}
	for _, keep := range []string{"full address:s:10.2.0.9", "smart sizing:i:1", "gatewayhostname:s:gw.example.cat:443",
		"use redirection server name:i:0", "audiomode:i: value:0", "redirectdrives:i:0", "redirectclipboard:i:0"} {
		if !strings.Contains("\n"+out, "\n"+keep+"\n") {
			t.Errorf("%q missing:\n%s", keep, out)
		}
	}
	if regexp.MustCompile(`(?m)^[/+]`).MatchString(out) {
		t.Errorf("/drive or +home-drive kept:\n%s", out)
	}
	if strings.Count(out, "redirectclipboard") != 1 {
		t.Errorf("clipboard more than once:\n%s", out)
	}
	if !strings.Contains(strings.Join(hardenRDP(cnRDP, true), "\n"), "redirectclipboard:i:1") {
		t.Error("clipboard not on when asked")
	}
}

func TestViewerWritesAPrivateFile(t *testing.T) {
	p := newCNPortal()
	p.routes["GET /api/v4/item/desktop/"+cnOwn+"/get-viewer/file-spice"] = `{"kind":"file","ext":"vv","content":"` + strings.ReplaceAll(cnVV, "\n", `\n`) + `"}`
	rt := t.TempDir()
	e, run := cnEnv(t, p, "linux", map[string]string{"XDG_RUNTIME_DIR": rt})
	if err := Viewer(e, []string{"athena"}); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(rt, "isard-"+cnOwn+".vv")
	if run.out.String() != f+"\n" {
		t.Errorf("printed %q", run.out)
	}
	b, _ := os.ReadFile(f)
	fi, _ := os.Stat(f)
	if (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) || !strings.Contains(string(b), "enable-usbredir=0") || strings.Contains(string(b), "usb-filter") {
		t.Errorf("mode %v, content:\n%s", fi.Mode(), b)
	}
	if strings.Contains(run.out.String()+run.err.String(), "password") {
		t.Error("the file's content was printed")
	}
	// No temp file left next to it.
	if m, _ := filepath.Glob(filepath.Join(rt, "*")); len(m) != 1 {
		t.Errorf("left: %v", m)
	}
	// A symlink at the path is refused (another user could point it anywhere).
	link := filepath.Join(t.TempDir(), "x.vv")
	if os.Symlink(filepath.Join(t.TempDir(), "target"), link) == nil {
		e, _ = cnEnv(t, p, "linux", nil)
		if err := Viewer(e, []string{"athena", link}); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Errorf("symlink: %v", err)
		}
	}
	if runtime.GOOS == "windows" {
		return // no mode bits
	}
	// A loose old file is made private.
	loose := filepath.Join(t.TempDir(), "y.vv")
	os.WriteFile(loose, []byte("old"), 0o644)
	e, _ = cnEnv(t, p, "linux", nil)
	if err := Viewer(e, []string{"athena", loose}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(loose); fi.Mode().Perm() != 0o600 {
		t.Errorf("loose file mode %v", fi.Mode())
	}
}

func TestViewerPlacesAndFallbacks(t *testing.T) {
	// No XDG_RUNTIME_DIR: the settings folder.
	p := newCNPortal()
	p.routes["GET /api/v3/desktop/"+cnOwn+"/viewer/file-spice"] = cnVV // the older API, the file itself
	e, run := cnEnv(t, p, "linux", map[string]string{"XDG_RUNTIME_DIR": ""})
	if err := Viewer(e, []string{"athena"}); err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(e.Dir, "isard-"+cnOwn+".vv"); run.out.String() != want+"\n" {
		t.Errorf("got %q want %q", run.out, want)
	}
	// Windows: %LOCALAPPDATA%\isardvdi-cli.
	la := t.TempDir()
	e, run = cnEnv(t, p, "windows", map[string]string{"LOCALAPPDATA": la})
	if err := Viewer(e, []string{"athena"}); err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(la, "isardvdi-cli", "isard-"+cnOwn+".vv"); run.out.String() != want+"\n" {
		t.Errorf("windows: got %q want %q", run.out, want)
	}
	// Neither answers: an error.
	p = newCNPortal()
	e, _ = cnEnv(t, p, "linux", nil)
	if err := Viewer(e, []string{"athena"}); err == nil || !strings.Contains(err.Error(), "is the desktop started?") {
		t.Errorf("%v", err)
	}
	if err := Viewer(e, nil); err == nil || !strings.Contains(err.Error(), "Usage") {
		t.Errorf("usage: %v", err)
	}
}

func cnSpice(p *cnPortal, id string) {
	p.routes["GET /api/v4/item/desktop/"+id+"/get-viewer/file-spice"] = `{"kind":"file","ext":"vv","content":"` + strings.ReplaceAll(cnVV, "\n", `\n`) + `"}`
}

func TestConsoleSpiceOwn(t *testing.T) {
	p := newCNPortal()
	cnSpice(p, cnOwn)
	rt := t.TempDir()
	e, run := cnEnv(t, p, "linux", map[string]string{"XDG_RUNTIME_DIR": rt})
	var modes [2]os.FileMode
	play := e.Exec
	e.Exec = func(c *exec.Cmd) error {
		f := c.Args[len(c.Args)-1]
		if fi, err := os.Stat(f); err == nil {
			modes[0] = fi.Mode().Perm()
		}
		if fi, err := os.Stat(filepath.Dir(f)); err == nil {
			modes[1] = fi.Mode().Perm()
		}
		return play(c)
	}
	if err := Console(e, []string{"athena"}); err != nil {
		t.Fatal(err)
	}
	a := run.cmds[0].Args
	if len(a) != 3 || a[0] != "/fake/bin/remote-viewer" || a[1] != "--spice-disable-usbredir" || !strings.HasPrefix(a[2], filepath.Join(rt, "isardvdi-console-")) {
		t.Errorf("argv %v", a)
	}
	if !strings.Contains(run.files[0], "enable-usbredir=0") || strings.Contains(run.files[0], "usb-filter") {
		t.Errorf("file the viewer got:\n%s", run.files[0])
	}
	if run.cmds[0].Env != nil {
		t.Error("your own desktop: the viewer's settings were replaced (clipboard should stay on)")
	}
	if runtime.GOOS != "windows" && (modes[0] != 0o600 || modes[1] != 0o700) {
		t.Errorf("while the viewer ran: file %o, folder %o (want 600, 700)", modes[0], modes[1])
	}
	if m, _ := filepath.Glob(filepath.Join(rt, "*")); len(m) != 0 {
		t.Errorf("not cleaned up: %v", m)
	}
}

func TestConsoleSpiceStudentNoClipboard(t *testing.T) {
	p := newCNPortal()
	cnSpice(p, cnStudent)
	e, run := cnEnv(t, p, "linux", nil)
	var settings string
	e.Exec = func(c *exec.Cmd) error {
		run.cmds = append(run.cmds, c)
		for _, kv := range c.Env {
			if v, ok := strings.CutPrefix(kv, "XDG_CONFIG_HOME="); ok {
				b, _ := os.ReadFile(filepath.Join(v, "virt-viewer", "settings"))
				settings = string(b)
			}
		}
		return nil
	}
	if err := Console(e, []string{"ASIX.1", "abdellah"}); err != nil {
		t.Fatal(err)
	}
	if settings != "[virt-viewer]\nshare-clipboard=false\n" {
		t.Errorf("settings %q", settings)
	}
	if !strings.Contains(run.err.String(), "Clipboard sharing is off") {
		t.Errorf("%s", run.err)
	}
	// --clipboard: on.
	e, run = cnEnv(t, p, "linux", nil)
	if err := Console(e, []string{"ASIX.1", "abdellah", "--clipboard"}); err != nil || run.cmds[0].Env != nil {
		t.Errorf("--clipboard: %v %v", err, run.cmds[0].Env)
	}
}

func TestConsoleSpiceWindowsFindsVirtViewer(t *testing.T) {
	pf := t.TempDir()
	for _, v := range []string{"VirtViewer v7.0-256", "VirtViewer v11.0-256", "VirtViewer v9.0-256"} {
		os.MkdirAll(filepath.Join(pf, v, "bin"), 0o755)
		os.WriteFile(filepath.Join(pf, v, "bin", "remote-viewer.exe"), nil, 0o755)
	}
	p := newCNPortal()
	cnSpice(p, cnOwn)
	la := t.TempDir()
	e, run := cnEnv(t, p, "windows", map[string]string{"ProgramFiles": pf, "LOCALAPPDATA": la}, "remote-viewer")
	if err := Console(e, []string{"athena"}); err != nil {
		t.Fatal(err)
	}
	a := run.cmds[0].Args
	if a[0] != filepath.Join(pf, "VirtViewer v11.0-256", "bin", "remote-viewer.exe") {
		t.Errorf("argv %v", a)
	}
	if !strings.HasPrefix(a[2], filepath.Join(la, "isardvdi-cli", "isardvdi-console-")) {
		t.Errorf("file not under LOCALAPPDATA: %s", a[2])
	}
	e, _ = cnEnv(t, p, "windows", map[string]string{"ProgramFiles": t.TempDir()}, "remote-viewer")
	if err := Console(e, []string{"athena"}); err == nil || !strings.Contains(err.Error(), "virt-viewer for Windows") {
		t.Errorf("missing: %v", err)
	}
	e, _ = cnEnv(t, p, "linux", nil, "remote-viewer")
	if err := Console(e, []string{"athena"}); err == nil || !strings.Contains(err.Error(), "remote-viewer") {
		t.Errorf("linux missing: %v", err)
	}
}

func cnRDPRoutes(p *cnPortal, id string) {
	p.routes["GET /api/v4/item/desktop/"+id+"/get-info"] = `{"id":"` + id + `","status":"Started","interfaces":[{"id":"default"},{"id":"wireguard"}]}`
	p.routes["GET /api/v4/item/desktop/"+id+"/get-viewer/file-rdpgw"] = `{"kind":"file","ext":"rdp","content":` + cnJSONString(cnRDP) + `}`
}

func cnJSONString(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`)
	return `"` + r.Replace(s) + `"`
}

func TestConsoleRDPLinux(t *testing.T) {
	p := newCNPortal()
	cnRDPRoutes(p, cnStudent)
	e, run := cnEnv(t, p, "linux", nil)
	if err := Console(e, []string{"ASIX.1", "abdellah", "--rdp"}); err != nil {
		t.Fatal(err)
	}
	a := run.cmds[0].Args
	if len(a) != 4 || a[0] != "/fake/bin/xfreerdp3" || a[2] != "+dynamic-resolution" || a[3] != "-clipboard" {
		t.Errorf("argv %v", a)
	}
	f := run.files[0]
	if !strings.Contains(f, "redirectclipboard:i:0\n") || strings.Contains(f, "redirectprinters:i:1") || strings.Contains(f, "\r") ||
		!strings.Contains(f, "password:s:pa ss:w\n") {
		t.Errorf("file:\n%s", f)
	}
	// Own desktop: clipboard on. Remmina when there's no FreeRDP.
	cnRDPRoutes(p, cnOwn)
	e, run = cnEnv(t, p, "linux", nil, "xfreerdp3", "sdl-freerdp3", "xfreerdp", "sdl-freerdp")
	if err := Console(e, []string{"athena", "--rdp"}); err != nil {
		t.Fatal(err)
	}
	if a := run.cmds[0].Args; len(a) != 3 || a[0] != "/fake/bin/remmina" || a[1] != "-c" || !strings.Contains(run.files[0], "redirectclipboard:i:1") {
		t.Errorf("remmina %v", a)
	}
	e, _ = cnEnv(t, p, "linux", nil, "*")
	if err := Console(e, []string{"athena", "--rdp"}); err == nil || !strings.Contains(err.Error(), "No RDP client") {
		t.Errorf("none: %v", err)
	}
	// get-info's interfaces as an object keyed by interface: read too.
	p.routes["GET /api/v4/item/desktop/"+cnOwn+"/get-info"] = `{"interfaces":{"default":{},"wireguard":{"ip":"10.2.0.5"}}}`
	e, run = cnEnv(t, p, "linux", nil)
	if err := Console(e, []string{"athena", "--rdp"}); err != nil || len(run.cmds) != 1 {
		t.Errorf("interfaces object: %v", err)
	}
	// No WireGuard interface.
	p.routes["GET /api/v4/item/desktop/"+cnOwn+"/get-info"] = `{"interfaces":[{"id":"default"}]}`
	e, run = cnEnv(t, p, "linux", nil)
	if err := Console(e, []string{"athena", "--rdp"}); err == nil || !strings.Contains(err.Error(), "no WireGuard interface") || len(run.cmds) != 0 {
		t.Errorf("no wireguard: %v", err)
	}
}

func TestConsoleRDPWindowsMstsc(t *testing.T) {
	orig := rdpProtect
	t.Cleanup(func() { rdpProtect = orig })
	var gotPW string
	rdpProtect = func(pw string) (string, error) { gotPW = pw; return "01000000d08c9ddf", nil }
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "System32"), 0o755)
	os.WriteFile(filepath.Join(root, "System32", "mstsc.exe"), nil, 0o755)
	p := newCNPortal()
	cnRDPRoutes(p, cnStudent)
	e, run := cnEnv(t, p, "windows", map[string]string{"SystemRoot": root, "LOCALAPPDATA": t.TempDir()}, "mstsc")
	if err := Console(e, []string{"ASIX.1", "abdellah", "--rdp"}); err != nil {
		t.Fatal(err)
	}
	a := run.cmds[0].Args
	if len(a) != 2 || a[0] != filepath.Join(root, "System32", "mstsc.exe") || !strings.HasSuffix(a[1], "console.rdp") {
		t.Errorf("argv %v", a)
	}
	f := run.files[0]
	if gotPW != "pa ss:w" || strings.Contains(f, "password:s:") || !strings.Contains(f, "\r\npassword 51:b:01000000d08c9ddf\r\n") {
		t.Errorf("password handling (%q):\n%s", gotPW, f)
	}
	if !strings.Contains(f, "redirectclipboard:i:0\r\n") || !strings.Contains(f, "gatewayaccesstoken:s:TOKEN\r\n") || strings.Contains(f, "redirectsmartcards:i:1") {
		t.Errorf("file:\n%s", f)
	}
	for _, x := range a {
		if strings.Contains(x, "pa ss") || strings.Contains(x, "TOKEN") {
			t.Errorf("a secret on the command line: %v", a)
		}
	}
	// DPAPI fails: no password in the file at all; mstsc asks.
	rdpProtect = func(string) (string, error) { return "", errors.New("no DPAPI") }
	e, run = cnEnv(t, p, "windows", map[string]string{"SystemRoot": root, "LOCALAPPDATA": t.TempDir()}, "mstsc")
	if err := Console(e, []string{"ASIX.1", "abdellah", "--rdp"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(run.files[0], "password") || !strings.Contains(run.err.String(), "type it when mstsc asks") {
		t.Errorf("fallback:\n%s\n%s", run.files[0], run.err)
	}
}

func TestConsoleBrowser(t *testing.T) {
	p := newCNPortal()
	p.routes["GET /api/v4/item/desktop/"+cnOwn+"/get-viewer/browser-vnc"] =
		`{"kind":"browser","viewer":"https://portal.example.cat/viewer/noVNC/","cookie":"a b&c=d/é"}`
	e, run := cnEnv(t, p, "linux", nil)
	if err := Console(e, []string{"athena", "--browser"}); err != nil {
		t.Fatal(err)
	}
	want := "https://portal.example.cat/viewer/noVNC/?cookie=a%20b%26c%3Dd%2F%C3%A9"
	if a := run.cmds[0].Args; len(a) != 2 || a[0] != "/fake/bin/xdg-open" || a[1] != want {
		t.Errorf("argv %v", a)
	}
	// Windows: url.dll's handler through rundll32, never cmd.exe.
	root := t.TempDir()
	e, run = cnEnv(t, p, "windows", map[string]string{"SystemRoot": root})
	if err := Console(e, []string{"athena", "--browser"}); err != nil {
		t.Fatal(err)
	}
	if a := run.cmds[0].Args; len(a) != 3 || a[0] != filepath.Join(root, "System32", "rundll32.exe") || a[1] != "url.dll,FileProtocolHandler" || a[2] != want {
		t.Errorf("windows argv %v", a)
	}
	// A URL that already carries the cookie is kept as it is.
	p.routes["GET /api/v4/item/desktop/"+cnOwn+"/get-viewer/browser-vnc"] = `{"kind":"browser","viewer":"https://portal.example.cat/v/?x=1&cookie=abc"}`
	e, run = cnEnv(t, p, "linux", nil)
	if err := Console(e, []string{"athena", "--browser"}); err != nil || run.cmds[0].Args[1] != "https://portal.example.cat/v/?x=1&cookie=abc" {
		t.Errorf("cookie kept: %v %v", err, run.cmds)
	}
	for _, bad := range []string{"http://portal.example.cat/v/", "file:///etc/passwd", "https://a.example/x\"y", `https://a.example/x\y`, "https://a.example/x y", "javascript:alert(1)//"} {
		p.routes["GET /api/v4/item/desktop/"+cnOwn+"/get-viewer/browser-vnc"] = `{"kind":"browser","viewer":` + cnJSONString(bad) + `,"cookie":"c"}`
		e, run = cnEnv(t, p, "linux", nil)
		if err := Console(e, []string{"athena", "--browser"}); err == nil || len(run.cmds) != 0 {
			t.Errorf("%q opened", bad)
		}
	}
}

func TestConsoleRetriesTheViewerAndChecksTheType(t *testing.T) {
	p := newCNPortal()
	cnSpice(p, cnOwn)
	p.fails["GET /api/v4/item/desktop/"+cnOwn+"/get-viewer/file-spice"] = 3
	e, run := cnEnv(t, p, "linux", nil)
	if err := Console(e, []string{"athena"}); err != nil || len(run.cmds) != 1 {
		t.Fatalf("%v", err)
	}
	p.routes["GET /api/v4/item/desktop/"+cnOwn+"/get-viewer/file-spice"] = `{"kind":"file","ext":"sh","content":"x"}`
	e, run = cnEnv(t, p, "linux", nil)
	if err := Console(e, []string{"athena"}); err == nil || !strings.Contains(err.Error(), "Unexpected viewer file type") || len(run.cmds) != 0 {
		t.Errorf("%v", err)
	}
	if err := Console(e, []string{"athena", "--what"}); err == nil || !strings.Contains(err.Error(), "Unknown flag") {
		t.Errorf("%v", err)
	}
	if err := Console(e, nil); err == nil || !strings.Contains(err.Error(), "Usage: isardvdi console") {
		t.Errorf("%v", err)
	}
	// A stopped desktop is started first; --no-start refuses.
	p = newCNPortal()
	cnSpice(p, cnOwn)
	p.routes["GET /api/v4/items/desktops"] = cnDesktops("Stopped", "")
	e, run = cnEnv(t, p, "linux", nil)
	if err := Console(e, []string{"athena", "--no-start"}); err == nil || len(run.cmds) != 0 {
		t.Errorf("--no-start: %v", err)
	}
	p.routes["PUT /api/v4/item/desktop/"+cnOwn+"/start"] = "{}"
	p.put = func(p *cnPortal, _ string) { p.routes["GET /api/v4/items/desktops"] = cnDesktops("Started", "") }
	e, run = cnEnv(t, p, "linux", nil)
	if err := Console(e, []string{"athena"}); err != nil || len(run.cmds) != 1 {
		t.Errorf("start: %v", err)
	}
}

// A stopped desktop without the WireGuard card is refused before anything is started (seen on a
// real portal: the start went out, then the refusal).
func TestConsoleRDPNoWireguardStartsNothing(t *testing.T) {
	p := newCNPortal()
	p.routes["GET /api/v4/items/desktops"] = cnDesktops("Stopped", "")
	p.routes["GET /api/v4/item/desktop/"+cnOwn+"/get-info"] = `{"status":"Stopped","interfaces":[{"id":"default"}]}`
	e, run := cnEnv(t, p, "linux", nil)
	if err := Console(e, []string{"athena", "--rdp"}); err == nil || !strings.Contains(err.Error(), "no WireGuard interface") || len(run.cmds) != 0 {
		t.Fatalf("%v", err)
	}
	for _, c := range p.called() {
		if strings.HasPrefix(c, "PUT ") {
			t.Errorf("started anyway: %v", p.called())
		}
	}
}

// rdp_not_ready (the portal hasn't seen the guest's RDP service yet) is waited out up to the start
// timeout, with one note; then a clear reason.
func TestConsoleRDPWaitsForRDPReady(t *testing.T) {
	p := newCNPortal()
	cnRDPRoutes(p, cnOwn)
	viewer := p.routes["GET /api/v4/item/desktop/"+cnOwn+"/get-viewer/file-rdpgw"]
	notReady := `409: {"error":"conflict","description_code":"rdp_not_ready"}`
	p.routes["GET /api/v4/item/desktop/"+cnOwn+"/get-viewer/file-rdpgw"] = notReady
	e, run := cnEnv(t, p, "linux", nil)
	n := 0
	e.Sleep = func(d time.Duration) {
		if n++; n == 15 { // 75 s later Windows' RDP is up
			p.mu.Lock()
			p.routes["GET /api/v4/item/desktop/"+cnOwn+"/get-viewer/file-rdpgw"] = viewer
			p.mu.Unlock()
		}
	}
	if err := Console(e, []string{"athena", "--rdp"}); err != nil || len(run.cmds) != 1 ||
		strings.Count(run.err.String(), "Waiting for the desktop's RDP service") != 1 {
		t.Fatalf("%v %d %s", err, len(run.cmds), run.err)
	}
	// Never ready: refused after the start timeout with the likely cause.
	p.routes["GET /api/v4/item/desktop/"+cnOwn+"/get-viewer/file-rdpgw"] = notReady
	e, run = cnEnv(t, p, "linux", map[string]string{"ISARDVDI_START_TIMEOUT": "20"})
	now := time.Now()
	e.Now = func() time.Time { return now }
	e.Sleep = func(d time.Duration) { now = now.Add(d) }
	if err := Console(e, []string{"athena", "--rdp"}); err == nil || !strings.Contains(err.Error(), "Remote Desktop on") || len(run.cmds) != 0 {
		t.Errorf("%v", err)
	}
}

// Waiting for Windows to start doesn't use up the tries: one bad answer after a long wait is retried.
func TestConsoleRDPSurvivesAHiccupAfterALongWait(t *testing.T) {
	p := newCNPortal()
	cnRDPRoutes(p, cnOwn)
	k := "GET /api/v4/item/desktop/" + cnOwn + "/get-viewer/file-rdpgw"
	good := p.routes[k]
	p.routes[k] = `409: {"error":"conflict","description_code":"rdp_not_ready"}`
	e, run := cnEnv(t, p, "linux", nil)
	n := 0
	e.Sleep = func(time.Duration) {
		n++
		p.mu.Lock()
		defer p.mu.Unlock()
		switch n {
		case 12:
			p.routes[k] = "502: bad gateway"
		case 13:
			p.routes[k] = good
		}
	}
	if err := Console(e, []string{"athena", "--rdp"}); err != nil || len(run.cmds) == 0 || n != 13 {
		t.Errorf("err %v, %d programs, %d waits", err, len(run.cmds), n)
	}
}
