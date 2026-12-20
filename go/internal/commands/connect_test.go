package commands

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jvidal86/isardvdi-cli/internal/api"
	"github.com/jvidal86/isardvdi-cli/internal/tty"
)

// The ssh/tunnel/console/viewer tests (bash: tests/test_tunnel.sh, test_deployment.sh "5 ssh
// through the bastion", test_security.sh/test_audit.sh RDP and SPICE hardening).

const (
	cnOwn     = "11111111-1111-4111-8111-111111111111" // your desktop "athena"
	cnStudent = "33333333-3333-4333-8333-333333333333" // a student's desktop in "ASIX.1"
	cnDep     = "44444444-4444-4444-8444-444444444444"
	cnTarget  = "22222222-2222-4222-8222-222222222222" // its bastion target
	cnIP      = "10.2.54.159"
)

const cnBastion = `{"bastion_enabled":true,"ssh":{"enabled":true,"port":22},"id":"` + cnTarget + `","bastion_domain":"bastion.example.cat","bastion_ssh_port":"443"}`

// cnPortal is a fake portal: "METHOD /path" -> body (status 200), or code: body ("503: x").
// put runs on every PUT, to change the routes (a started desktop).
type cnPortal struct {
	mu     sync.Mutex
	calls  []string
	routes map[string]string
	put    func(p *cnPortal, path string)
	fails  map[string]int // "METHOD /path" -> how many times to answer 500 first
}

func (p *cnPortal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := r.Method + " " + r.URL.Path
	p.calls = append(p.calls, k)
	if p.fails[k] > 0 {
		p.fails[k]--
		http.Error(w, `{"error":"busy"}`, 500)
		return
	}
	if r.Method == "PUT" && p.put != nil {
		p.put(p, r.URL.Path)
	}
	body, ok := p.routes[k]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if code, rest, ok := strings.Cut(body, ": "); ok && len(code) == 3 && code[0] >= '1' && code[0] <= '5' {
		var n int
		fmt.Sscan(code, &n)
		http.Error(w, rest, n)
		return
	}
	fmt.Fprint(w, body)
}

func (p *cnPortal) set(k, v string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.routes[k] = v
}

func (p *cnPortal) called() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string{}, p.calls...)
}

func cnDesktops(status, ip string) string {
	return `{"desktops":[` + desktopJSON(cnOwn, "athena", status, ip, "") + `]}`
}

func cnStudents(status, ip string) string {
	return `{"desktops":[` + desktopJSON(cnStudent, "Linux", status, ip, "Abdellah A") + `]}`
}

// newCNPortal: athena Started with its IP; the student Started with an IP; the bastion on.
func newCNPortal() *cnPortal {
	return &cnPortal{routes: map[string]string{
		"GET /api/v4/items/desktops":                                cnDesktops("Started", cnIP),
		"GET /api/v4/items/deployments":                             `{"deployments":[{"id":"` + cnDep + `","name":"ASIX.1"}]}`,
		"GET /api/v4/item/deployment/" + cnDep + "/videowall":       cnStudents("Started", "10.2.1.1"),
		"GET /api/v4/item/desktop/" + cnOwn + "/bastion/active":     cnBastion,
		"GET /api/v4/item/desktop/" + cnStudent + "/bastion/active": cnBastion,
		"GET /api/v4/item/user/bastion-ssh-key":                     `{"ssh_key":"ssh-ed25519 AAAA x"}`,
		"GET /api/v4/items/bastions":                                `[]`,
	}, fails: map[string]int{}}
}

// cnRun is one run's record: the programs started (with a copy of the file they were given, as
// it was while they ran, and the env they got) and the output.
type cnRun struct {
	cmds  []*exec.Cmd
	files []string // content of the last argument, read while the program "runs"
	out   *bytes.Buffer
	err   *bytes.Buffer
}

func (r *cnRun) argv(i int) string { return strings.Join(r.cmds[i].Args, " ") }

type cnExitErr int

func (c cnExitErr) Error() string { return "exit" }
func (c cnExitErr) ExitCode() int { return int(c) }

// cnEnv is an Env on the fake portal, with fake programs (all found under /fake/bin unless
// missing lists them), a fake clock, the network seams faked (port 22 answers; no local port
// busy) and a temporary home.
func cnEnv(t *testing.T, p *cnPortal, goos string, vars map[string]string, missing ...string) (*Env, *cnRun) {
	t.Helper()
	srv := httptest.NewTLSServer(p)
	t.Cleanup(srv.Close)
	cl := api.New(srv.URL, staticCreds{})
	cl.HTTP = srv.Client()
	now := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	run := &cnRun{out: &bytes.Buffer{}, err: &bytes.Buffer{}}
	if vars == nil {
		vars = map[string]string{}
	}
	if _, ok := vars["XDG_RUNTIME_DIR"]; !ok {
		vars["XDG_RUNTIME_DIR"] = t.TempDir()
	}
	gone := map[string]bool{}
	for _, m := range missing {
		gone[m] = true
	}
	e := &Env{Out: run.out, Err: run.err, Dir: t.TempDir(), HTTP: cl, GOOS: goos,
		Getenv: func(k string) string { return vars[k] },
		Now:    func() time.Time { return now },
		Sleep:  func(d time.Duration) { now = now.Add(d) },
		LookPath: func(n string) (string, error) {
			if gone[n] || gone["*"] {
				return "", errors.New("not found")
			}
			return "/fake/bin/" + n, nil
		},
		Confirm: func(string) (bool, error) { return false, tty.ErrNoTerminal },
	}
	e.Exec = func(c *exec.Cmd) error {
		run.cmds = append(run.cmds, c)
		f := ""
		if n := len(c.Args); n > 1 {
			if b, err := os.ReadFile(c.Args[n-1]); err == nil {
				f = string(b)
			} else if n > 3 {
				if b, err := os.ReadFile(c.Args[1]); err == nil { // FreeRDP: the file comes first
					f = string(b)
				}
			}
		}
		run.files = append(run.files, f)
		return nil
	}
	cnSeams(t, func(string, time.Duration) error { return nil }, nil, nil)
	return e, run
}

// cnSeams replaces the network seams for one test: dial for the desktops (127.0.0.1 always
// refuses: no local port busy), listen (nil: always works), the interfaces.
func cnSeams(t *testing.T, dial func(string, time.Duration) error, listen func(string) error, ifs []connIface) {
	t.Helper()
	od, ol, oi := connDial, connListen, connIfaces
	t.Cleanup(func() { connDial, connListen, connIfaces = od, ol, oi })
	connDial = func(addr string, to time.Duration) error {
		if strings.HasPrefix(addr, "127.0.0.1:") {
			return errors.New("refused")
		}
		return dial(addr, to)
	}
	if listen == nil {
		listen = func(string) error { return nil }
	}
	connListen = listen
	connIfaces = func() ([]connIface, error) { return ifs, nil }
}

const preTunnel = "-N -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3"

func TestTunnelPortSpecs(t *testing.T) {
	p := newCNPortal()
	e, run := cnEnv(t, p, "linux", nil)
	if err := Tunnel(e, []string{"athena", "15432:5432", "--bastion"}); err != nil {
		t.Fatal(err, run.err)
	}
	want := "/fake/bin/ssh -p 443 -o ForwardAgent=no -o ForwardX11=no " + preTunnel +
		" -L 127.0.0.1:15432:localhost:5432 " + cnTarget + "@bastion.example.cat"
	if got := run.argv(0); got != want {
		t.Errorf("LOCAL:PORT\n got %s\nwant %s", got, want)
	}
	if !strings.Contains(run.err.String(), "localhost:15432 -> localhost:5432 on the desktop") {
		t.Errorf("doesn't say what is forwarded: %s", run.err)
	}

	e, run = cnEnv(t, p, "linux", nil)
	if err := Tunnel(e, []string{"athena", "8080", "15433:172.18.0.2:5432", "--bastion"}); err != nil {
		t.Fatal(err)
	}
	if got := run.argv(0); !strings.Contains(got, "-L 127.0.0.1:8080:localhost:8080 -L 127.0.0.1:15433:172.18.0.2:5432 "+cnTarget+"@") {
		t.Errorf("PORT and LOCAL:HOST:PORT: %s", got)
	}

	e, run = cnEnv(t, p, "linux", nil)
	if err := Tunnel(e, []string{"athena", "15432:05432", "--bastion"}); err != nil {
		t.Fatal(err)
	}
	if got := run.argv(0); !strings.Contains(got, "-L 127.0.0.1:15432:localhost:5432 ") {
		t.Errorf("leading zeros not read as decimal: %s", got)
	}
}

func TestTunnelRefusesBadSpecsBeforeAnyCall(t *testing.T) {
	for _, bad := range []string{"0", "70000", "15432:", ":5432", "1:2:3:4", "1:-oProxyCommand=x:22", "1:a b:22", "5432x", "1::22"} {
		p := newCNPortal()
		e, run := cnEnv(t, p, "linux", nil)
		if err := Tunnel(e, []string{"athena", bad, "--bastion"}); err == nil {
			t.Errorf("%q accepted", bad)
		}
		if len(run.cmds) != 0 || len(p.called()) != 0 {
			t.Errorf("%q: ssh %d, calls %v", bad, len(run.cmds), p.called())
		}
	}
	p := newCNPortal()
	e, run := cnEnv(t, p, "linux", nil)
	if err := Tunnel(e, []string{"athena", "15432", "15432:5432", "--bastion"}); err == nil || !strings.Contains(err.Error(), "given twice") || len(run.cmds) != 0 {
		t.Errorf("same local port twice: %v", err)
	}
	if err := Tunnel(e, []string{"athena"}); err == nil || !strings.Contains(err.Error(), "Usage: isardvdi tunnel") {
		t.Errorf("no port: %v", err)
	}
	if err := Tunnel(e, []string{"athena", "5432", "--what"}); err == nil || len(run.cmds) != 0 {
		t.Errorf("unknown flag: %v", err)
	}
	if err := Tunnel(e, []string{"athena", "5432", "-l"}); err == nil {
		t.Error("-l without a user accepted")
	}
	if err := Tunnel(e, []string{"--help"}); err != nil || !strings.Contains(run.out.String(), "PORT-SPEC") {
		t.Errorf("--help: %v %s", err, run.out)
	}
}

func TestTunnelLocalPortInUse(t *testing.T) {
	for _, tc := range []struct {
		name, goos, hint string
		dialBusy         bool
	}{
		{"something answers", "linux", "ss -ltnp 'sport = :15432'", true},
		{"can't listen (Windows)", "windows", "netstat -ano | findstr :15432", false},
	} {
		p := newCNPortal()
		e, run := cnEnv(t, p, tc.goos, nil)
		if tc.dialBusy {
			connDial = func(string, time.Duration) error { return nil } // every port answers
		} else {
			connListen = func(a string) error {
				if a == "127.0.0.1:15432" {
					return errors.New("in use")
				}
				return nil
			}
		}
		err := Tunnel(e, []string{"athena", "15432:5432", "--bastion"})
		if err == nil || !strings.Contains(err.Error(), "already in use") || !strings.Contains(err.Error(), tc.hint) ||
			!strings.Contains(err.Error(), "15433:localhost:5432") {
			t.Errorf("%s: %v", tc.name, err)
		}
		if len(run.cmds) != 0 || len(p.called()) != 0 {
			t.Errorf("%s: not refused before connecting", tc.name)
		}
	}
}

func TestTunnelTargets(t *testing.T) {
	p := newCNPortal()
	e, run := cnEnv(t, p, "linux", nil)
	if err := Tunnel(e, []string{"ASIX.1", "abdellah", "13306:3306"}); err != nil {
		t.Fatal(err)
	}
	if got := run.argv(0); !strings.HasSuffix(got, "-L 127.0.0.1:13306:localhost:3306 "+cnTarget+"@bastion.example.cat") {
		t.Errorf("a student's desktop, no --bastion: %s", got)
	}
	e, run = cnEnv(t, p, "linux", nil)
	if err := Tunnel(e, []string{"ASIX.1", "abdellah", "13306:3306", "-l", "root"}); err == nil || len(run.cmds) != 0 {
		t.Errorf("-l through the bastion: %v", err)
	}
	// Your own desktop over the VPN.
	e, run = cnEnv(t, p, "linux", nil)
	if err := Tunnel(e, []string{"athena", "15432:5432", "-l", "postgres"}); err != nil {
		t.Fatal(err)
	}
	want := "/fake/bin/ssh -o HostKeyAlias=isardvdi-" + cnOwn + " -o ForwardAgent=no -o ForwardX11=no " + preTunnel +
		" -L 127.0.0.1:15432:localhost:5432 postgres@" + cnIP
	if got := run.argv(0); got != want {
		t.Errorf("VPN\n got %s\nwant %s", got, want)
	}
}

func TestSSHBastionPlain(t *testing.T) {
	p := newCNPortal()
	e, run := cnEnv(t, p, "linux", nil)
	if err := SSH(e, []string{"athena", "--bastion", "--", "uptime"}); err != nil {
		t.Fatal(err)
	}
	if got, want := run.argv(0), "/fake/bin/ssh -p 443 -o ForwardAgent=no -o ForwardX11=no "+cnTarget+"@bastion.example.cat uptime"; got != want {
		t.Errorf("\n got %s\nwant %s", got, want)
	}
	if !strings.Contains(run.err.String(), "Bastion: bastion.example.cat:443 (first use") {
		t.Errorf("first use not said: %s", run.err)
	}
	b, _ := os.ReadFile(filepath.Join(e.Dir, "bastion-host"))
	if string(b) != "bastion.example.cat:443\n" {
		t.Errorf("bastion host not remembered: %q", b)
	}
	if fi, _ := os.Stat(filepath.Join(e.Dir, "bastion-host")); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("bastion-host mode %v", fi.Mode())
	}
}

func TestSSHStudentThroughTheBastion(t *testing.T) {
	p := newCNPortal()
	e, run := cnEnv(t, p, "linux", nil)
	if err := SSH(e, []string{"ASIX.1", "abdellah", "--", "hostname"}); err != nil {
		t.Fatal(err)
	}
	if got, want := run.argv(0), "/fake/bin/ssh -p 443 -o ForwardAgent=no -o ForwardX11=no "+cnTarget+"@bastion.example.cat hostname"; got != want {
		t.Errorf("\n got %s\nwant %s", got, want)
	}
	if err := SSH(e, []string{"ASIX.1", "abdellah", "-l", "root"}); err == nil || len(run.cmds) != 1 {
		t.Errorf("-l through the bastion: %v", err)
	}
}

func TestSSHOldCommandFormGetsAHint(t *testing.T) {
	p := newCNPortal()
	e, run := cnEnv(t, p, "linux", nil)
	err := SSH(e, []string{"coolify", "uptime"})
	if err == nil || !strings.Contains(err.Error(), "isardvdi ssh coolify -- uptime") || len(run.cmds) != 0 {
		t.Errorf("%v", err)
	}
	if err := SSH(e, []string{"a", "b", "c"}); err == nil || !strings.Contains(err.Error(), "Too many arguments") {
		t.Errorf("three words: %v", err)
	}
	if err := SSH(e, nil); err == nil || !strings.Contains(err.Error(), "Usage: isardvdi ssh") {
		t.Errorf("no words: %v", err)
	}
	if err := SSH(e, []string{"athena", "--what"}); err == nil || !strings.Contains(err.Error(), "Unknown flag") {
		t.Errorf("unknown flag: %v", err)
	}
}

func TestSSHServerValuesRefusedBeforeSSH(t *testing.T) {
	for _, bad := range [][2]string{
		{`"bastion.example.cat"`, `"evil.example -oProxyCommand=x"`}, {`"443"`, `"99999"`},
		{`"` + cnTarget + `"`, `"../x"`}, {`"bastion.example.cat"`, `"-oProxyCommand=x"`}, {`"443"`, `"-p1"`},
	} {
		p := newCNPortal()
		p.routes["GET /api/v4/item/desktop/"+cnStudent+"/bastion/active"] = strings.Replace(cnBastion, bad[0], bad[1], 1)
		e, run := cnEnv(t, p, "linux", nil)
		if err := SSH(e, []string{"ASIX.1", "abdellah"}); err == nil || len(run.cmds) != 0 {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestSSHBastionRefusals(t *testing.T) {
	for _, tc := range []struct{ name, active, key, want string }{
		{"bastion off", `{"bastion_enabled":true,"ssh":{"enabled":false},"id":"` + cnTarget + `","bastion_domain":"bastion.example.cat","bastion_ssh_port":"443"}`, "", "isardvdi bastion on " + cnDep},
		{"no bastion target yet", `{"exists":false,"ssh":{"enabled":false,"port":22},"bastion_enabled":false}`, "", "isardvdi bastion on"},
		{"portal bastion off", `{"bastion_enabled":false,"ssh":{"enabled":true},"id":"` + cnTarget + `"}`, "", "switched off on this portal"},
		{"no profile key", cnBastion, `{"ssh_key":""}`, "bastion key"},
	} {
		p := newCNPortal()
		p.routes["GET /api/v4/item/desktop/"+cnStudent+"/bastion/active"] = tc.active
		if tc.key != "" {
			p.routes["GET /api/v4/item/user/bastion-ssh-key"] = tc.key
		}
		e, run := cnEnv(t, p, "linux", nil)
		err := SSH(e, []string{"ASIX.1", "abdellah"})
		if err == nil || !strings.Contains(err.Error(), tc.want) || len(run.cmds) != 0 {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	// Your own desktop with --bastion, off: the hint names it.
	p := newCNPortal()
	p.routes["GET /api/v4/item/desktop/"+cnOwn+"/bastion/active"] = `{"ssh":{"enabled":false}}`
	e, _ := cnEnv(t, p, "linux", nil)
	if err := SSH(e, []string{"athena", "--bastion"}); err == nil || !strings.Contains(err.Error(), "isardvdi bastion on --desktop "+cnOwn) {
		t.Errorf("own: %v", err)
	}
}

func TestSSHBastionNoVPNIPExplainsTheCard(t *testing.T) {
	p := newCNPortal()
	p.routes["GET /api/v4/item/deployment/"+cnDep+"/videowall"] = cnStudents("Started", "")
	e, run := cnEnv(t, p, "linux", map[string]string{"ISARDVDI_START_TIMEOUT": "5"})
	err := SSH(e, []string{"ASIX.1", "abdellah"})
	if err == nil || !strings.Contains(err.Error(), "WireGuard") || len(run.cmds) != 0 {
		t.Errorf("%v", err)
	}
}

func TestSSHBastionHostRemembered(t *testing.T) {
	p := newCNPortal()
	e, run := cnEnv(t, p, "linux", nil)
	os.WriteFile(filepath.Join(e.Dir, "bastion-host"), []byte("bastion.example.cat:443\n"), 0o600)
	p.routes["GET /api/v4/item/desktop/"+cnStudent+"/bastion/active"] = strings.Replace(cnBastion, "bastion.example.cat", "evil.example.org", 1)
	err := SSH(e, []string{"ASIX.1", "abdellah"})
	if err == nil || !strings.Contains(err.Error(), "add -y") || !strings.Contains(run.err.String(), "different bastion") || len(run.cmds) != 0 {
		t.Errorf("different host, no terminal: %v %s", err, run.err)
	}
	if b, _ := os.ReadFile(filepath.Join(e.Dir, "bastion-host")); string(b) != "bastion.example.cat:443\n" {
		t.Errorf("remembered host changed: %q", b)
	}
	// Said no.
	e.Confirm = func(string) (bool, error) { return false, nil }
	if err := SSH(e, []string{"ASIX.1", "abdellah"}); err == nil || !strings.Contains(err.Error(), "Not connected") {
		t.Errorf("no: %v", err)
	}
	// Said yes: connects and remembers the new one.
	e.Confirm = func(string) (bool, error) { return true, nil }
	if err := SSH(e, []string{"ASIX.1", "abdellah"}); err != nil || len(run.cmds) != 1 {
		t.Fatalf("yes: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(e.Dir, "bastion-host")); string(b) != "evil.example.org:443\n" {
		t.Errorf("new host not remembered: %q", b)
	}
	// A port with a leading zero is read as decimal 443.
	p.routes["GET /api/v4/item/desktop/"+cnStudent+"/bastion/active"] = strings.Replace(cnBastion, `"443"`, `"0443"`, 1)
	os.WriteFile(filepath.Join(e.Dir, "bastion-host"), []byte("bastion.example.cat:443\n"), 0o600)
	e2, run2 := cnEnv(t, p, "linux", nil)
	e2.Dir = e.Dir
	if err := SSH(e2, []string{"ASIX.1", "abdellah"}); err != nil || run2.cmds[0].Args[2] != "443" {
		t.Errorf("0443: %v %v", err, run2.cmds)
	}
}

func TestSSHOverTheVPN(t *testing.T) {
	p := newCNPortal()
	e, run := cnEnv(t, p, "linux", map[string]string{"SSH_USER": "envuser"})
	if err := SSH(e, []string{"athena"}); err != nil {
		t.Fatal(err)
	}
	want := "/fake/bin/ssh -o HostKeyAlias=isardvdi-" + cnOwn + " -o ForwardAgent=no -o ForwardX11=no envuser@" + cnIP
	if got := run.argv(0); got != want {
		t.Errorf("\n got %s\nwant %s", got, want)
	}
	env := strings.Join(run.cmds[0].Env, "\n")
	if !strings.Contains("\n"+env+"\n", "\nDISPLAY=\n") {
		t.Error("DISPLAY not emptied for ssh")
	}
	// The config's SSH_USER wins over the environment; -l over both.
	os.WriteFile(filepath.Join(e.Dir, "config"), []byte("URL=https://portal.example.cat\nSSH_USER=cfguser\n"), 0o600)
	e2, run2 := cnEnv(t, p, "linux", map[string]string{"SSH_USER": "envuser"})
	e2.Dir = e.Dir
	if err := SSH(e2, []string{"athena", "--", "-v", "uptime"}); err != nil {
		t.Fatal(err)
	}
	if got := run2.argv(0); !strings.HasSuffix(got, " cfguser@"+cnIP+" -v uptime") {
		t.Errorf("config user: %s", got)
	}
	e3, run3 := cnEnv(t, p, "linux", nil)
	if err := SSH(e3, []string{"athena", "-l", "root"}); err != nil || !strings.HasSuffix(run3.argv(0), " root@"+cnIP) {
		t.Errorf("-l: %v", err)
	}
	e4, run4 := cnEnv(t, p, "linux", nil)
	if err := SSH(e4, []string{"athena"}); err != nil || !strings.HasSuffix(run4.argv(0), " isard@"+cnIP) {
		t.Errorf("fallback isard: %v", err)
	}
}

func TestSSHUserCannotBecomeAnOption(t *testing.T) {
	p := newCNPortal()
	for _, u := range []string{"-oProxyCommand=x", "a b", "-", "x\x1b[2J", "a\tb", "x\u009b"} {
		e, run := cnEnv(t, p, "linux", nil)
		if err := SSH(e, []string{"athena", "-l", u}); err == nil || len(run.cmds) != 0 {
			t.Errorf("%q accepted", u)
		}
	}
	// What bash accepted and ssh reads as a user: a domain account.
	for _, u := range []string{"jo@corp.example", `CORP\jo`, "isard"} {
		e, run := cnEnv(t, p, "linux", nil)
		if err := SSH(e, []string{"athena", "-l", u}); err != nil || !strings.HasSuffix(run.argv(0), " "+u+"@"+cnIP) {
			t.Errorf("%q: %v", u, err)
		}
	}
	// From the config file too.
	e, run := cnEnv(t, p, "linux", nil)
	os.WriteFile(filepath.Join(e.Dir, "config"), []byte("URL=https://portal.example.cat\nSSH_USER=-oProxyCommand=x\n"), 0o600)
	if err := SSH(e, []string{"athena"}); err == nil || len(run.cmds) != 0 {
		t.Errorf("config user accepted: %v", err)
	}
}

func TestSSHPassesOnTheExitStatus(t *testing.T) {
	p := newCNPortal()
	e, _ := cnEnv(t, p, "linux", nil)
	e.Exec = func(*exec.Cmd) error { return cnExitErr(5) }
	var xe *ExitError
	if err := SSH(e, []string{"athena"}); !errors.As(err, &xe) || xe.Code != 5 {
		t.Errorf("%v", err)
	}
	e.Exec = func(*exec.Cmd) error { return cnExitErr(-1) } // killed by a signal
	if err := SSH(e, []string{"athena"}); !errors.As(err, &xe) || xe.Code != 130 {
		t.Errorf("signal: %v", err)
	}
	e.Exec = func(*exec.Cmd) error { return errors.New("exec: no such file") }
	if err := SSH(e, []string{"athena"}); err == nil || errors.As(err, &xe) {
		t.Errorf("not run: %v", err)
	}
}

func TestSSHStartsAStoppedDesktop(t *testing.T) {
	p := newCNPortal()
	p.routes["GET /api/v4/items/desktops"] = cnDesktops("Stopped", "")
	p.routes["PUT /api/v4/item/desktop/"+cnOwn+"/start"] = "{}"
	p.put = func(p *cnPortal, path string) { p.routes["GET /api/v4/items/desktops"] = cnDesktops("Started", cnIP) }
	e, run := cnEnv(t, p, "linux", nil)
	if err := SSH(e, []string{"athena"}); err != nil || len(run.cmds) != 1 {
		t.Fatalf("%v", err)
	}
	if !strings.Contains(run.err.String(), "Desktop is Stopped — starting it...") {
		t.Errorf("%s", run.err)
	}
	// --no-start refuses.
	p.routes["GET /api/v4/items/desktops"] = cnDesktops("Stopped", "")
	e, run = cnEnv(t, p, "linux", nil)
	if err := SSH(e, []string{"athena", "--no-start"}); err == nil || !strings.Contains(err.Error(), "--no-start requested") || len(run.cmds) != 0 {
		t.Errorf("--no-start: %v", err)
	}
	// A junk IP from the server never reaches ssh (waits for a real one, then times out).
	p.routes["GET /api/v4/items/desktops"] = cnDesktops("Started", "1.2.3.4;id")
	e, run = cnEnv(t, p, "linux", map[string]string{"ISARDVDI_START_TIMEOUT": "3"})
	if err := SSH(e, []string{"athena"}); err == nil || !strings.Contains(err.Error(), "Timed out after 3 s") || len(run.cmds) != 0 {
		t.Errorf("junk IP: %v", err)
	}
}

func TestSSHUnreachableSaysWhyFromTheTunnelState(t *testing.T) {
	refuse := func(string, time.Duration) error { return errors.New("timeout") }
	for _, tc := range []struct {
		name string
		ifs  []connIface
		conf string
		want string
	}{
		{"tunnel up, stale", []connIface{{Name: "isard-vpn", Up: true}}, "", "isardvdi vpn reload"},
		{"under another name", []connIface{{Name: "isardnew", Up: true, Addrs: []string{"10.0.52.97"}}}, "[Interface]\nAddress = 10.0.52.97/32\n", "update that tunnel's own copy"},
		{"down", []connIface{{Name: "eth0", Up: true, Addrs: []string{"192.168.1.5"}}}, "[Interface]\nAddress = 10.0.52.97/32\n", "Run: isardvdi vpn up"},
	} {
		p := newCNPortal()
		e, run := cnEnv(t, p, "linux", nil)
		cnSeams(t, refuse, nil, tc.ifs)
		if tc.conf != "" {
			os.WriteFile(filepath.Join(e.Dir, "isard-vpn.conf"), []byte(tc.conf), 0o600)
		}
		err := SSH(e, []string{"athena"})
		if err == nil || !strings.Contains(err.Error(), "Cannot reach "+cnIP+":22") || !strings.Contains(err.Error(), tc.want) || len(run.cmds) != 0 {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func TestSSHOnWindowsUsesTheBuiltInClient(t *testing.T) {
	root := t.TempDir()
	exe := filepath.Join(root, "System32", "OpenSSH", "ssh.exe")
	os.MkdirAll(filepath.Dir(exe), 0o755)
	os.WriteFile(exe, nil, 0o755)
	p := newCNPortal()
	e, run := cnEnv(t, p, "windows", map[string]string{"SystemRoot": root}, "ssh")
	if err := SSH(e, []string{"athena"}); err != nil {
		t.Fatal(err)
	}
	if run.cmds[0].Path != exe || run.cmds[0].Args[0] != exe || !strings.HasSuffix(run.argv(0), "isard@"+cnIP) {
		t.Errorf("%s", run.argv(0))
	}
	// On PATH: that one.
	e, run = cnEnv(t, p, "windows", map[string]string{"SystemRoot": root})
	if err := SSH(e, []string{"athena"}); err != nil || run.cmds[0].Path != "/fake/bin/ssh" {
		t.Errorf("PATH: %v", err)
	}
	// Nowhere: says how to add it.
	e, _ = cnEnv(t, p, "windows", map[string]string{"SystemRoot": t.TempDir()}, "ssh")
	if err := SSH(e, []string{"athena"}); err == nil || !strings.Contains(err.Error(), "OpenSSH Client") {
		t.Errorf("missing: %v", err)
	}
	// Linux, missing.
	e, _ = cnEnv(t, p, "linux", nil, "ssh")
	if err := SSH(e, []string{"athena"}); err == nil || !strings.Contains(err.Error(), "Missing dependency: ssh") {
		t.Errorf("linux missing: %v", err)
	}
}

// The real busy-port check, against a real listener on 127.0.0.1.
func TestLocalPortBusyForReal(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no local listener:", err)
	}
	defer l.Close()
	n := l.Addr().(*net.TCPAddr).Port
	e := &Env{GOOS: "linux"}
	if !e.localPortBusy(n) {
		t.Errorf("port %d in use not seen", n)
	}
	l.Close()
	if e.localPortBusy(n) {
		t.Errorf("port %d free seen as busy", n)
	}
}

type fakeExit int

func (f fakeExit) Error() string { return "exit" }
func (f fakeExit) ExitCode() int { return int(f) }

// A child ended by Ctrl-C exits 130: killed by a signal (Unix, -1) or STATUS_CONTROL_C_EXIT (Windows).
func TestChildStatusCtrlC(t *testing.T) {
	ctrlC := int64(0xC000013A)
	for _, c := range []struct{ in, want int }{{-1, 130}, {int(ctrlC), 130}, {3, 3}} {
		var x *ExitError
		if err := childStatus(fakeExit(c.in)); !errors.As(err, &x) || x.Code != c.want {
			t.Errorf("%d: %v", c.in, err)
		}
	}
}

// A free port this user may not listen on (below 1024 on Linux, a reserved range on Windows) is
// not "already in use": the message says why and suggests a port that can work.
func TestTunnelPortDenied(t *testing.T) {
	for _, tc := range []struct{ goos, want string }{
		{"linux", "needs root here"}, {"windows", "excludedportrange"},
	} {
		p := newCNPortal()
		e, run := cnEnv(t, p, tc.goos, nil)
		denied := error(&net.OpError{Op: "listen", Err: os.NewSyscallError("bind", syscall.EACCES)})
		if tc.goos == "windows" {
			denied = &net.OpError{Op: "listen", Err: os.NewSyscallError("bind", syscall.Errno(10013))}
		}
		connListen = func(string) error { return denied }
		if !portDenied(denied) {
			continue // that system's error: tested when the tests run there (CI runs both)
		}
		err := Tunnel(e, []string{"athena", "1023:5432", "--bastion"})
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "already in use") || len(run.cmds) != 0 {
			t.Errorf("%s: %v", tc.goos, err)
		}
	}
}

// The port-22 check waits long enough for WireGuard's first handshake after idle (2.2 s measured
// on Windows): a 2 s check called a working tunnel stale.
func TestSSHProbeWaitsForTheHandshake(t *testing.T) {
	p := newCNPortal()
	e, _ := cnEnv(t, p, "linux", nil)
	var waited time.Duration
	cnSeams(t, func(addr string, to time.Duration) error {
		if strings.HasSuffix(addr, ":22") {
			waited = to
		}
		return nil
	}, nil, nil)
	if err := SSH(e, []string{"athena"}); err != nil {
		t.Fatal(err)
	}
	if waited < 5*time.Second {
		t.Errorf("the port-22 check waits %v", waited)
	}
}
