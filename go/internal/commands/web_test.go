package commands

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jvidal86/isardvdi-cli/internal/api"
	"github.com/jvidal86/isardvdi-cli/internal/browsertoken"
	"github.com/jvidal86/isardvdi-cli/internal/config"
)

// The web command (bash: tests/test_web.sh sections 1-9). Everything is faked: the browser
// lookup, the portal (an httptest server), ssh, python3, PowerShell, the Windows clipboard and
// the home folder. Nothing touches the real ~/.ssh, clipboard, browser profiles or keyring.

// renewPortal answers POST /authentication/renew. It logs "METHOD path|Authorization|Content-Type|body".
type renewPortal struct {
	mu     sync.Mutex
	log    []string
	code   int    // status to answer
	answer string // body to answer
	abort  bool   // close the connection without an answer

	maintenance bool // what its public maintenance page says
}

func (p *renewPortal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	body, _ := io.ReadAll(r.Body)
	p.log = append(p.log, r.Method+" "+r.URL.Path+"|"+r.Header.Get("Authorization")+"|"+r.Header.Get("Content-Type")+"|"+string(body))
	code, answer, abort, maintenance := p.code, p.answer, p.abort, p.maintenance
	p.mu.Unlock()
	if maintenance && r.URL.Path == "/api/v4/maintenance/status" {
		io.WriteString(w, `{"enabled":true}`)
		return
	}
	if abort {
		panic(http.ErrAbortHandler)
	}
	if r.URL.Path != "/authentication/renew" {
		http.NotFound(w, r)
		return
	}
	w.WriteHeader(code)
	io.WriteString(w, answer)
}

func (p *renewPortal) requests() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.log...)
}

type webEnv struct {
	*akEnv
	p      *renewPortal
	url    string
	calls  [][]string // every program run: path, then arguments
	stdins []string   // what each one got on stdin
	sshOut string
	sshErr error
	runErr map[string]error // by program base name
	clip   []string         // what went on the (fake) Windows clipboard
	clears []uint32
}

func newWebEnv(t *testing.T) *webEnv {
	t.Helper()
	a := newAKEnv(t, &keyPortal{})
	p := &renewPortal{code: 200}
	srv := httptest.NewTLSServer(p)
	t.Cleanup(srv.Close)
	if err := config.Save(a.Dir, &config.Config{URL: srv.URL, Username: "ana@example.cat", SSHUser: "isard"}); err != nil {
		t.Fatal(err)
	}
	cl := api.New(srv.URL, staticCreds{})
	cl.HTTP = srv.Client()
	a.Env.HTTP, a.Env.cfg = cl, nil
	w := &webEnv{akEnv: a, p: p, url: srv.URL, runErr: map[string]error{}}
	a.GOOS = "linux" // the same expectations when the tests run on Windows; tests set "windows"
	a.vars["DBUS_SESSION_BUS_ADDRESS"] = ""
	a.LookPath = func(n string) (string, error) {
		switch n {
		case "ssh", "python3":
			return "/usr/bin/" + n, nil
		}
		return "", errors.New("not found")
	}
	a.Exec = func(c *exec.Cmd) error {
		w.calls = append(w.calls, append([]string{c.Path}, c.Args[1:]...))
		in := ""
		if c.Stdin != nil {
			b, _ := io.ReadAll(c.Stdin)
			in = string(b)
		}
		w.stdins = append(w.stdins, in)
		base := filepath.Base(c.Path)
		if base == "ssh" {
			if c.Stdout != nil {
				io.WriteString(c.Stdout, w.sshOut)
			}
			return w.sshErr
		}
		return w.runErr[base]
	}
	saved := []any{stdinTerminal, vpnOSRelease, clipSet, clipClearIf, webSelf}
	t.Cleanup(func() {
		stdinTerminal = saved[0].(func(*Env) bool)
		vpnOSRelease = saved[1].(string)
		clipSet = saved[2].(func(string) (uint32, error))
		clipClearIf = saved[3].(func(uint32) (bool, error))
		webSelf = saved[4].(func() (string, error))
	})
	stdinTerminal = func(*Env) bool { return false }
	vpnOSRelease = filepath.Join(t.TempDir(), "osrelease") // missing: not WSL
	clipSet = func(s string) (uint32, error) { w.clip = append(w.clip, s); return 42, nil }
	clipClearIf = func(seq uint32) (bool, error) { w.clears = append(w.clears, seq); return true, nil }
	webSelf = func() (string, error) { return "/opt/isardvdi/isardvdi", nil }
	return w
}

// webExitCode is the exit status main would give err.
func webExitCode(err error) int {
	var xe *ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &xe):
		return xe.Code
	}
	var he *api.HTTPError
	if errors.As(err, &he) && he.Temporary() {
		return 75
	}
	return 1
}

// all is everything the command wrote and its error.
func (w *webEnv) all(err error) string {
	s := w.out.String() + w.err.String()
	if err != nil {
		s += err.Error()
	}
	return s
}

func (w *webEnv) reset() {
	w.out.Reset()
	w.err.Reset()
	w.calls, w.stdins, w.clip, w.finder = nil, nil, nil, nil
	w.p.mu.Lock()
	w.p.log = nil
	w.p.mu.Unlock()
	w.Env.cfg = nil
}

func webLogin(uid string, expIn time.Duration) string {
	return akTok(fmt.Sprintf(`{"type":"login","session_id":"s1","exp":%d,"data":{"user_id":%q,"name":"Me"}}`, akNow.Add(expIn).Unix(), uid))
}

// ---- 1, 2: keepalive

func TestWebKeepaliveRenews(t *testing.T) {
	w := newWebEnv(t)
	w.setKey(t, akKey(akUID, 60*24*time.Hour))
	old, fresh := webLogin(akUID, -10*time.Minute), webLogin(akUID, time.Hour)
	w.found, w.foundErr = old, nil
	w.p.answer = `{"token":"` + fresh + `"}`
	err := Web(w.Env, []string{"keepalive"})
	if err != nil || !strings.Contains(w.out.String(), "Web session renewed: valid until") {
		t.Fatalf("%v\n%s", err, w.all(err))
	}
	// The tray reads the time with this expression, from stdout.
	if !regexp.MustCompile(`valid until \S+ (\d{2}:\d{2})`).MatchString(w.out.String()) || !strings.Contains(w.out.String(), "(60 min).") {
		t.Errorf("tray can't read: %q", w.out)
	}
	if len(w.finder) != 1 || w.finder[0] != akUID+" 1m0s true" {
		t.Errorf("asks the browser for this account's token, expired ones too: %q", w.finder)
	}
	req := w.p.requests()
	if len(req) != 1 || req[0] != "POST /authentication/renew|Bearer "+old+"|application/json|{}" {
		t.Errorf("request %q", req)
	}
	if strings.Contains(w.all(nil), fresh) || strings.Contains(w.all(nil), old) {
		t.Error("a token was printed")
	}
	if len(w.calls) != 0 {
		t.Errorf("ran %q", w.calls)
	}
}

func TestWebKeepaliveFailures(t *testing.T) {
	old, fresh := webLogin(akUID, -10*time.Minute), webLogin(akUID, time.Hour)

	w := newWebEnv(t)
	err := Web(w.Env, []string{"keepalive"})
	if webExitCode(err) != 3 || len(w.p.requests()) != 0 || !strings.Contains(err.Error(), "sign in") || strings.Contains(err.Error(), "Firefox") {
		t.Errorf("no session in the browser: %d %v %q", webExitCode(err), err, w.p.requests())
	}
	w.reset()
	w.GOOS = "windows"
	err = Web(w.Env, []string{"keepalive"})
	if webExitCode(err) != 3 || !strings.Contains(err.Error(), "only Firefox") {
		t.Errorf("Windows: says only Firefox is read: %v", err)
	}
	w.GOOS = ""

	w.reset()
	w.found, w.foundErr = old, nil
	w.p.code, w.p.answer = 401, `{"error":"invalid_session"}`
	err = Web(w.Env, []string{"keepalive"})
	if webExitCode(err) != 4 || !strings.Contains(err.Error(), "sign in") || !strings.Contains(err.Error(), "may not have saved it yet") {
		t.Errorf("401 with the browser's old token: %d %v", webExitCode(err), err)
	}
	w.reset()
	w.found = fresh
	w.p.code = 403
	err = Web(w.Env, []string{"keepalive"})
	if webExitCode(err) != 4 || strings.Contains(err.Error(), "may not have saved") {
		t.Errorf("403, still-valid token: no hint: %d %v", webExitCode(err), err)
	}
	w.reset()
	w.found = old
	w.p.abort = true
	err = Web(w.Env, []string{"keepalive"})
	if webExitCode(err) != 75 || !strings.Contains(err.Error(), "(HTTP 000)") {
		t.Errorf("no answer: %d %v", webExitCode(err), err)
	}
	w.reset()
	w.p.abort, w.p.code, w.p.answer = false, 502, "<html>bad gateway</html>"
	if err = Web(w.Env, []string{"keepalive"}); webExitCode(err) != 75 {
		t.Errorf("server error: %d %v", webExitCode(err), err)
	}
	w.reset()
	w.p.code, w.p.answer = 400, "\x1b[31mbad\x1b[0m"
	if err = Web(w.Env, []string{"keepalive"}); webExitCode(err) != 1 || strings.Contains(err.Error(), "\x1b") || !strings.Contains(err.Error(), "HTTP 400 on POST /authentication/renew") {
		t.Errorf("another answer: exit 1, cleaned: %d %q", webExitCode(err), err)
	}
	w.reset()
	w.p.code, w.p.answer = 200, `{"token":"not-a-jwt"}`
	if err = Web(w.Env, []string{"keepalive"}); err != nil || w.out.String() != "Web session renewed.\n" {
		t.Errorf("renewed, odd answer: still exit 0: %v %q", err, w.out)
	}
	w.reset()
	if err = Web(w.Env, []string{"keepalive", "extra"}); err == nil || !strings.Contains(err.Error(), "Usage: isardvdi web keepalive") || len(w.finder) != 0 {
		t.Errorf("extra argument: %v", err)
	}
	w.reset()
	w.found = "x.y\nX-Evil: 1.z"
	if err = Web(w.Env, []string{"keepalive"}); webExitCode(err) != 1 || len(w.p.requests()) != 0 {
		t.Errorf("junk from the browser never reaches a header: %v", err)
	}
	w.reset()
	findBrowserToken = func(*Env, string, time.Duration, bool) (string, error) { return "", errLookupInterrupted }
	if err = Web(w.Env, []string{"keepalive"}); webExitCode(err) != 130 {
		t.Errorf("Ctrl-C during the lookup: %d", webExitCode(err))
	}
}

func TestWebUsage(t *testing.T) {
	w := newWebEnv(t)
	for _, args := range [][]string{nil, {"nope"}} {
		err := Web(w.Env, args)
		if err == nil || !strings.HasPrefix(err.Error(), "Usage: isardvdi web keepalive") || !strings.Contains(err.Error(), "web link [USER@]HOST [--cloudflare]") {
			t.Errorf("%q: %v", args, err)
		}
		if strings.Contains(err.Error(), "token") || strings.Contains(err.Error(), "receive") {
			t.Error("internal subcommands are not in the usage")
		}
	}
	if _, ok := Registry["web"]; !ok {
		t.Error("web is dispatched")
	}
}

// ---- 4: the checks on a shared session

func TestCheckSharedToken(t *testing.T) {
	w := newWebEnv(t)
	w.setKey(t, akKey(akUID, 60*24*time.Hour))
	cases := map[string]struct{ tkn, want string }{
		"your fresh session": {webLogin(akUID, time.Hour), ""},
		"another account":    {webLogin("someone-else", time.Hour), "another IsardVDI account"},
		"an API key":         {akKey(akUID, time.Hour), "not a portal session"},
		"expired":            {webLogin(akUID, -time.Minute), "expired"},
		"not a token":        {"hello", "not an IsardVDI session"},
		"header injection":   {webLogin(akUID, time.Hour) + "\r\nX: 1", "not an IsardVDI session"},
	}
	for name, c := range cases {
		err := checkSharedToken(w.Env, c.tkn)
		if (c.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// ---- 5: web pull from the other computer

func TestWebPullFromTheOtherComputer(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Linux clipboard helper's checks (checkHelper) are Unix only")
	}
	w := newWebEnv(t)
	w.setKey(t, akKey(akUID, 60*24*time.Hour))
	fresh := webLogin(akUID, time.Hour)
	rememberWebPeer(w.Env, "jvidal@pc.example")
	w.vars["XDG_DATA_HOME"] = t.TempDir()
	helper := filepath.Join(w.vars["XDG_DATA_HOME"], "isardvdi-cli", "secret_clipboard.py")
	os.MkdirAll(filepath.Dir(helper), 0o755)
	os.WriteFile(helper, []byte("# fake\n"), 0o644)
	w.sshOut = fresh + "\n"
	err := Web(w.Env, []string{"pull"})
	if err != nil || !strings.Contains(w.out.String(), "Use the shared session") {
		t.Fatalf("%v\n%s", err, w.all(err))
	}
	if len(w.calls) != 2 {
		t.Fatalf("calls %q", w.calls)
	}
	ssh := w.calls[0]
	want := []string{"/usr/bin/ssh", "-T", "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "--", "jvidal@pc.example"}
	if strings.Join(ssh[:8], " ") != strings.Join(want, " ") || !strings.HasSuffix(ssh[8], `exec "$p" web token`) || w.stdins[0] != "" {
		t.Errorf("runs 'web token' there, after --, no forwarding, nothing on stdin: %q", ssh)
	}
	py := w.calls[1]
	if strings.Join(py, " ") != "/usr/bin/python3 -I "+helper+" --seconds 60" || w.stdins[1] != fresh+"\n" {
		t.Errorf("clipboard helper: %q stdin %q", py, w.stdins[1])
	}
	if strings.Contains(w.all(nil), fresh) || strings.Contains(strings.Join(py, " "), fresh) {
		t.Error("the session was printed or put on a command line")
	}

	// The other computer hands another account's session: refused, nothing on the clipboard.
	w.reset()
	w.sshOut = webLogin("someone-else", time.Hour)
	if err := Web(w.Env, []string{"pull"}); err == nil || len(w.calls) != 1 {
		t.Errorf("another account's session: %v %q", err, w.calls)
	}
	// Its session has ended: ssh exits 4.
	w.reset()
	w.sshOut, w.sshErr = "", &ExitError{Code: 4}
	if err := Web(w.Env, []string{"pull"}); err == nil || !strings.Contains(err.Error(), "exit 4") {
		t.Errorf("ended there: %v", err)
	}
	// --print: just the session, into a pipe only.
	w.reset()
	w.sshOut, w.sshErr = fresh, nil
	if err := Web(w.Env, []string{"pull", "--print"}); err != nil || w.out.String() != fresh+"\n" || len(w.calls) != 1 {
		t.Errorf("--print: %v %q", err, w.out)
	}
	w.reset()
	stdoutTerminal = func(*Env) bool { return true }
	if err := Web(w.Env, []string{"pull", "--print"}); err == nil || !strings.Contains(err.Error(), "only into a pipe, never to the screen") || len(w.calls) != 0 {
		t.Errorf("--print on a terminal: %v", err)
	}
	stdoutTerminal = func(*Env) bool { return false }
	// No clipboard helper: says so.
	os.Remove(helper)
	w.reset()
	if err := Web(w.Env, []string{"pull"}); err == nil || !strings.Contains(err.Error(), "No clipboard") {
		t.Errorf("no helper: %v", err)
	}
	// Bad arguments: nothing runs.
	for _, args := range [][]string{{"pull", "--from"}, {"pull", "--bad"}, {"pull", "--from", "-oProxyCommand=x"}, {"pull", "--from", "a b"}} {
		w.reset()
		if err := Web(w.Env, args); err == nil || len(w.calls) != 0 {
			t.Errorf("%q: %v", args, err)
		}
	}
	// --from remembers a new destination, keeping the rest of the config.
	w.reset()
	if err := Web(w.Env, []string{"pull", "--print", "--from", "other@pc2.example"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := savedWebPeer(w.Env); got != "other@pc2.example" || w.calls[0][7] != "other@pc2.example" {
		t.Errorf("remembered %q", got)
	}
	if c, err := config.Load(w.Dir); err != nil || c.SSHUser != "isard" {
		t.Errorf("config kept: %v", err)
	}
}

// ---- 6: push / receive / pull of a received session

func TestWebPush(t *testing.T) {
	w := newWebEnv(t)
	w.setKey(t, akKey(akUID, 60*24*time.Hour))
	old, fresh := webLogin(akUID, -10*time.Minute), webLogin(akUID, time.Hour)
	w.found, w.foundErr = old, nil
	w.p.answer = `{"token":"` + fresh + `"}`
	rememberWebPeer(w.Env, "isardvdi-peer")
	err := Web(w.Env, []string{"push"})
	if err != nil || !strings.Contains(w.out.String(), "Sent.") {
		t.Fatalf("%v\n%s", err, w.all(err))
	}
	if len(w.calls) != 1 || w.stdins[0] != fresh+"\n" || !strings.HasSuffix(w.calls[0][len(w.calls[0])-1], `exec "$p" web receive`) {
		t.Errorf("renews, then sends the fresh session on ssh's stdin: %q %q", w.calls, w.stdins)
	}
	if strings.Contains(strings.Join(w.calls[0], " "), fresh) || strings.Contains(strings.Join(w.calls[0], " "), old) {
		t.Error("a session on ssh's command line")
	}
	if len(w.p.requests()) != 1 {
		t.Error("renewed first")
	}
	// Not found in the browser: pasted (piped in here).
	w.reset()
	w.found, w.foundErr = "", browsertoken.ErrNone
	w.Env.In = strings.NewReader(fresh + "\n")
	if err := Web(w.Env, []string{"push"}); err != nil || w.stdins[0] != fresh+"\n" {
		t.Errorf("pasted: %v", err)
	}
	// ssh fails.
	w.reset()
	w.found, w.foundErr = old, nil
	w.sshErr = &ExitError{Code: 255}
	if err := Web(w.Env, []string{"push"}); err == nil || !strings.Contains(err.Error(), "Couldn't send the session to isardvdi-peer (exit 255") {
		t.Errorf("ssh failed: %v", err)
	}
	if err := Web(w.Env, []string{"push", "--to"}); err == nil || !strings.Contains(err.Error(), "--to needs") {
		t.Errorf("--to alone: %v", err)
	}
	// Nowhere to send it (a new env: the browser-lookup fake is global, so last).
	w2 := newWebEnv(t)
	if err := Web(w2.Env, []string{"push"}); err == nil || !strings.Contains(err.Error(), "--to") || len(w2.finder) != 0 {
		t.Errorf("no peer: %v", err)
	}
}

func TestWebReceiveAndPullHere(t *testing.T) {
	w := newWebEnv(t)
	w.setKey(t, akKey(akUID, 60*24*time.Hour))
	file := filepath.Join(w.Dir, webSessionName)
	fresh := webLogin(akUID, time.Hour)

	w.Env.In = strings.NewReader(webLogin("someone-else", time.Hour) + "\n")
	if err := Web(w.Env, []string{"receive"}); err == nil {
		t.Error("another account's session stored")
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("something stored")
	}
	w.reset()
	w.Env.In = strings.NewReader(fresh + "\n")
	if err := Web(w.Env, []string{"receive"}); err != nil || !strings.Contains(w.out.String(), "Received the session (until ") {
		t.Fatalf("%v %s", err, w.all(err))
	}
	b, _ := os.ReadFile(file)
	fi, _ := os.Stat(file)
	if string(b) != fresh+"\n" || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Errorf("stored, private: %q %v", b, fi.Mode())
	}
	if strings.Contains(w.all(nil), fresh) {
		t.Error("printed")
	}
	w.reset()
	stdinTerminal = func(*Env) bool { return true }
	if err := Web(w.Env, []string{"receive"}); err == nil || !strings.Contains(err.Error(), "from a pipe") {
		t.Errorf("receive from a terminal: %v", err)
	}
	stdinTerminal = func(*Env) bool { return false }

	// pull here, no peer: the received session, renewed first, on the (Windows) clipboard.
	w.reset()
	w.GOOS = "windows"
	newer := webLogin(akUID, 58*time.Minute)
	w.p.answer = `{"token":"` + newer + `"}`
	if err := Web(w.Env, []string{"pull"}); err != nil {
		t.Fatalf("%v %s", err, w.all(err))
	}
	if b, _ := os.ReadFile(file); string(b) != newer+"\n" || len(w.clip) != 1 || w.clip[0] != newer {
		t.Errorf("renewed and stored: %q clip %q", b, w.clip)
	}
	if r := w.p.requests(); len(r) != 1 || !strings.Contains(r[0], "Bearer "+fresh) {
		t.Errorf("renewed with the received one: %q", r)
	}
	// It has ended: exit 4, file removed.
	w.reset()
	w.p.code, w.p.answer = 401, "{}"
	if err := Web(w.Env, []string{"pull"}); webExitCode(err) != 4 {
		t.Errorf("ended: %v", err)
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("file kept")
	}
	// Nothing received and no peer.
	w.reset()
	if err := Web(w.Env, []string{"pull"}); err == nil || !strings.Contains(err.Error(), "--from") || len(w.p.requests()) != 0 {
		t.Errorf("nothing: %v", err)
	}
}

func TestWebToken(t *testing.T) {
	w := newWebEnv(t)
	w.setKey(t, akKey(akUID, 60*24*time.Hour))
	fresh := webLogin(akUID, time.Hour)
	w.found, w.foundErr = webLogin(akUID, -time.Minute), nil
	w.p.answer = `{"token":"` + fresh + `"}`
	if err := Web(w.Env, []string{"token"}); err != nil || w.out.String() != fresh+"\n" {
		t.Errorf("into a pipe: %v %q", err, w.out)
	}
	w.reset()
	stdoutTerminal = func(*Env) bool { return true }
	if err := Web(w.Env, []string{"token"}); err == nil || !strings.Contains(err.Error(), "only writes into a pipe") || len(w.finder) != 0 {
		t.Errorf("onto a terminal: %v", err)
	}
	stdoutTerminal = func(*Env) bool { return false }
	w.reset()
	w.p.answer = `{"token":"` + webLogin("someone-else", time.Hour) + `"}`
	if err := Web(w.Env, []string{"token"}); err == nil || w.out.Len() != 0 {
		t.Errorf("another account's: %v", err)
	}
	w.reset()
	w.found, w.foundErr = "", browsertoken.ErrNone
	if err := Web(w.Env, []string{"token"}); webExitCode(err) != 3 || w.out.Len() != 0 {
		t.Errorf("no browser session: %v", err)
	}
}

// ---- 8: the clipboard

func TestWebClipboardWindows(t *testing.T) {
	w := newWebEnv(t)
	w.GOOS = "windows"
	if err := webClipboard(w.Env, "fake-session"); err != nil {
		t.Fatal(err)
	}
	if len(w.clip) != 1 || w.clip[0] != "fake-session" {
		t.Errorf("clipboard %q", w.clip)
	}
	if len(w.calls) != 1 || strings.Join(w.calls[0], " ") != "/opt/isardvdi/isardvdi web clipboard-clear 42" || w.stdins[0] != "" {
		t.Errorf("the clearer gets the sequence number only: %q %q", w.calls, w.stdins)
	}
	if len(w.clears) != 0 {
		t.Error("cleared at once")
	}
	// The clearer can't start: emptied now, and said.
	w.reset()
	w.runErr["isardvdi"] = errors.New("can't start")
	if err := webClipboard(w.Env, "fake-session"); err == nil || len(w.clears) != 1 || w.clears[0] != 42 {
		t.Errorf("clearer failed: %v %v", err, w.clears)
	}
	// The clipboard can't be set.
	clipSet = func(string) (uint32, error) { return 0, errors.New("busy") }
	if err := webClipboard(w.Env, "fake-session"); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Errorf("%v", err)
	}
}

func TestWebClipboardClear(t *testing.T) {
	w := newWebEnv(t)
	w.GOOS = "windows"
	var slept time.Duration
	w.Sleep = func(d time.Duration) { slept += d }
	if err := Web(w.Env, []string{"clipboard-clear", "42"}); err != nil || slept != 60*time.Second || len(w.clears) != 1 || w.clears[0] != 42 {
		t.Errorf("%v %v %v", err, slept, w.clears)
	}
	for _, args := range [][]string{{"clipboard-clear"}, {"clipboard-clear", "-1"}, {"clipboard-clear", "x"}, {"clipboard-clear", "1", "2"}} {
		if err := Web(w.Env, args); err == nil {
			t.Errorf("%q accepted", args)
		}
	}
	w.GOOS = "linux"
	if err := Web(w.Env, []string{"clipboard-clear", "1"}); err == nil {
		t.Error("not on Linux")
	}
}

func TestWebClipboardWSL(t *testing.T) {
	w := newWebEnv(t)
	os.WriteFile(vpnOSRelease, []byte("6.6.87.2-microsoft-standard-WSL2\n"), 0o644)
	w.GOOS = "linux"
	w.LookPath = func(n string) (string, error) {
		if n == "powershell.exe" {
			return "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe", nil
		}
		return "", errors.New("not found")
	}
	if err := webClipboard(w.Env, "fake-session"); err != nil {
		t.Fatal(err)
	}
	c := w.calls[0]
	if len(c) != 6 || c[1] != "-NoProfile" || c[4] != "-Command" || c[5] != wslClipboardPS || w.stdins[0] != "fake-session\n" {
		t.Errorf("%q stdin %q", c, w.stdins)
	}
	for _, f := range []string{"ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard", "Start-Sleep -Seconds 60"} {
		if !strings.Contains(wslClipboardPS, f) {
			t.Errorf("script lacks %s", f)
		}
	}
	if strings.Contains(strings.Join(c, " "), "fake-session") {
		t.Error("on the command line")
	}
}

func TestWebClipboardQtHelper(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Linux clipboard helper's checks (checkHelper) are Unix only")
	}
	w := newWebEnv(t)
	w.GOOS = "linux"
	data := t.TempDir()
	w.vars["XDG_DATA_HOME"] = data
	if err := webClipboard(w.Env, "fake-session"); err == nil || !strings.Contains(err.Error(), "No clipboard helper") || !strings.Contains(err.Error(), "--print") || len(w.calls) != 0 {
		t.Errorf("no helper (a Go-only install): %v", err)
	}
	helper := filepath.Join(data, "isardvdi-cli", "secret_clipboard.py")
	os.MkdirAll(filepath.Dir(helper), 0o755)
	os.WriteFile(helper, []byte("# fake\n"), 0o666)
	os.Chmod(helper, 0o666)
	w.runErr["python3"] = &ExitError{Code: 1}
	if err := webClipboard(w.Env, "fake-session"); !errors.Is(err, errNoClipboard) {
		t.Errorf("helper fails (no Qt, no display): %v", err)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(helper); fi.Mode().Perm()&0o022 != 0 {
			t.Error("helper's permissions not fixed (check_helper)")
		}
	}
}

// ---- 7: the extension

func TestWebExtension(t *testing.T) {
	w := newWebEnv(t)
	// The fixture is what bin/isardvdi's web_extension wrote for https://portal.example:8443.
	config.Save(w.Dir, &config.Config{URL: "https://portal.example:8443", SSHUser: "isard"})
	w.Env.cfg = nil
	dir := filepath.Join(t.TempDir(), "ext")
	if err := Web(w.Env, []string{"extension", dir}); err != nil || !strings.Contains(w.out.String(), "Wrote the 'IsardVDI session' extension to: "+dir) {
		t.Fatalf("%v %s", err, w.all(err))
	}
	for _, n := range []string{"manifest.json", "popup.html", "popup.js"} {
		got, _ := os.ReadFile(filepath.Join(dir, n))
		want, err := os.ReadFile(filepath.Join("testdata", "web-extension", n))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s differs from bash's:\n%s", n, got)
		}
	}
	js, _ := os.ReadFile(filepath.Join(dir, "popup.js"))
	html, _ := os.ReadFile(filepath.Join(dir, "popup.html"))
	for _, s := range []string{"name: 'isardvdi_session', value: t, path: '/', secure: true, sameSite: 'strict'", "c.session_id !== 'api-key'", "c.exp * 1000 > Date.now()", "navigator.clipboard.writeText('')"} {
		if !strings.Contains(string(js), s) {
			t.Errorf("popup.js lacks %s", s)
		}
	}
	if regexp.MustCompile(`fetch\(|XMLHttpRequest|<script src=.http`).Match(append(js, html...)) {
		t.Error("remote code or network calls")
	}
	// Run again: replaced.
	if err := Web(w.Env, []string{"extension", dir}); err != nil {
		t.Error(err)
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(t.TempDir(), "link")
		os.Symlink(dir, link)
		if err := Web(w.Env, []string{"extension", link}); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Errorf("through a symlink: %v", err)
		}
	}
	if err := Web(w.Env, []string{"extension", "a", "b"}); err == nil {
		t.Error("two folders")
	}
}

func TestWebExtensionDefaultFolder(t *testing.T) {
	w := newWebEnv(t)
	w.GOOS = "linux"
	w.vars["XDG_DATA_HOME"] = filepath.Join(t.TempDir(), "data")
	if d, _ := extDefaultDir(w.Env); d != filepath.Join(w.vars["XDG_DATA_HOME"], "isardvdi-cli", "browser-extension") {
		t.Errorf("Linux: %s", d)
	}
	delete(w.vars, "XDG_DATA_HOME")
	if d, _ := extDefaultDir(w.Env); d != filepath.Join(w.vars["HOME"], ".local", "share", "isardvdi-cli", "browser-extension") {
		t.Errorf("Linux, no XDG_DATA_HOME: %s", d)
	}
	w.GOOS = "windows"
	w.vars["USERPROFILE"] = filepath.Join(t.TempDir(), "ana")
	if d, _ := extDefaultDir(w.Env); d != filepath.Join(w.vars["USERPROFILE"], "isardvdi-session-extension") {
		t.Errorf("Windows: %s", d)
	}
	// WSL: the Windows user's folder.
	if runtime.GOOS == "windows" {
		return // WSL paths are Linux paths
	}
	w.GOOS = "linux"
	os.WriteFile(vpnOSRelease, []byte("5.15-microsoft-standard-WSL2"), 0o644)
	w.LookPath = func(n string) (string, error) { return "/x/" + n, nil }
	w.Exec = func(c *exec.Cmd) error {
		w.calls = append(w.calls, c.Args)
		switch filepath.Base(c.Path) {
		case "cmd.exe":
			io.WriteString(c.Stdout, "C:\\Users\\ana\r\n")
		case "wslpath":
			io.WriteString(c.Stdout, "/mnt/c/Users/ana\n")
		}
		return nil
	}
	if d, _ := extDefaultDir(w.Env); d != "/mnt/c/Users/ana/isardvdi-session-extension" || w.calls[1][1] != `C:\Users\ana` {
		t.Errorf("WSL: %s %q", d, w.calls)
	}
}

// ---- 9: web link

func linkEnv(t *testing.T) (*webEnv, string) {
	w := newWebEnv(t)
	home := t.TempDir()
	w.vars["HOME"], w.vars["USERPROFILE"] = home, home
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	return w, filepath.Join(home, ".ssh", "config")
}

func TestWebLink(t *testing.T) {
	w, cfg := linkEnv(t)
	w.GOOS = runtime.GOOS // a real temporary path for cloudflared
	os.WriteFile(cfg, []byte("Host work\n    HostName work.example\n"), 0o644)
	cf := filepath.Join(t.TempDir(), "cloudflared")
	w.LookPath = func(n string) (string, error) {
		switch n {
		case "ssh":
			return "/usr/bin/ssh", nil
		case "cloudflared":
			return cf, nil
		}
		return "", errors.New("not found")
	}
	err := Web(w.Env, []string{"link", "jvidal@ssh.example.com", "--cloudflare"})
	if err != nil || !strings.Contains(w.out.String(), "Connected") {
		t.Fatalf("%v %s", err, w.all(err))
	}
	b, _ := os.ReadFile(cfg)
	want := "# isardvdi-cli: the other computer for 'isardvdi web pull/push' (isardvdi web link)\nHost isardvdi-peer\n    HostName ssh.example.com\n    User jvidal\n" +
		"    ProxyCommand \"" + cf + "\" access ssh --hostname %h\nMatch all\n# isardvdi-cli end\n\nHost work\n    HostName work.example\n"
	if string(b) != want {
		t.Errorf("config:\n%s\nwant\n%s", b, want)
	}
	if fi, _ := os.Stat(cfg); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	if p, _ := savedWebPeer(w.Env); p != "isardvdi-peer" {
		t.Errorf("remembered %q", p)
	}
	if len(w.calls) != 1 || strings.Join(w.calls[0], " ") != "/usr/bin/ssh -o ConnectTimeout=60 -o ForwardAgent=no -o ForwardX11=no -- isardvdi-peer true" {
		t.Errorf("tested: %q", w.calls)
	}
	if !strings.Contains(w.out.String(), "through Cloudflare Access") {
		t.Error(w.out.String())
	}

	// Run again without --cloudflare: replaced, not added twice, the rest kept byte for byte.
	w.reset()
	if err := Web(w.Env, []string{"link", "other.example.com"}); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(cfg)
	want2 := "# isardvdi-cli: the other computer for 'isardvdi web pull/push' (isardvdi web link)\nHost isardvdi-peer\n    HostName other.example.com\nMatch all\n# isardvdi-cli end\n\nHost work\n    HostName work.example\n"
	if string(b) != want2 {
		t.Errorf("again:\n%s", b)
	}
	// The connection fails.
	w.reset()
	w.sshErr = &ExitError{Code: 255}
	if err := Web(w.Env, []string{"link", "h.example"}); err == nil || !strings.Contains(err.Error(), "connection failed") {
		t.Errorf("%v", err)
	}
}

func TestWebLinkKeepsTheRestByteForByte(t *testing.T) {
	w, cfg := linkEnv(t)
	rest := "# mine\r\nHost a\r\n    HostName a.example\r\n\r\n\r\nHost b" // CRLF, blank lines, no final newline
	ours := linkBlock("u", "x.example", "")
	os.WriteFile(cfg, []byte("Host z\n"+ours+"\n"+rest), 0o600)
	if err := Web(w.Env, []string{"link", "y.example"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(cfg)
	if string(b) != linkBlock("", "y.example", "")+"\nHost z\n"+rest {
		t.Errorf("%q", b)
	}
	// A start marker without its end: the file is left alone.
	broken := "Host z\n" + linkStart + " for ...\nHost isardvdi-peer\nHost mine\n"
	os.WriteFile(cfg, []byte(broken), 0o600)
	w.reset()
	if err := Web(w.Env, []string{"link", "y.example"}); err == nil || !strings.Contains(err.Error(), "by hand") || len(w.calls) != 0 {
		t.Errorf("%v", err)
	}
	if b, _ := os.ReadFile(cfg); string(b) != broken {
		t.Error("changed")
	}
	if runtime.GOOS != "windows" {
		os.Remove(cfg)
		target := filepath.Join(t.TempDir(), "real-config")
		os.WriteFile(target, []byte("Host t\n"), 0o600)
		os.Symlink(target, cfg)
		if err := Web(w.Env, []string{"link", "y.example"}); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Errorf("symlink: %v", err)
		}
		if b, _ := os.ReadFile(target); string(b) != "Host t\n" {
			t.Error("written through the link")
		}
	}
	// Notepad's UTF-8 byte order mark stays first; a UTF-16 file is refused, untouched.
	os.Remove(cfg)
	os.WriteFile(cfg, []byte("\xef\xbb\xbfHost a\r\n"), 0o600)
	w.reset()
	if err := Web(w.Env, []string{"link", "y.example"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(cfg); string(b) != "\xef\xbb\xbf"+linkBlock("", "y.example", "")+"\nHost a\r\n" {
		t.Errorf("BOM: %q", b)
	}
	utf16 := "\xff\xfeH\x00o\x00s\x00t\x00"
	os.WriteFile(cfg, []byte(utf16), 0o600)
	w.reset()
	if err := Web(w.Env, []string{"link", "y.example"}); err == nil || !strings.Contains(err.Error(), "UTF-8") {
		t.Errorf("UTF-16: %v", err)
	}
	if b, _ := os.ReadFile(cfg); string(b) != utf16 {
		t.Error("UTF-16 file changed")
	}
	// No file yet: just our entry.
	w2, cfg2 := linkEnv(t)
	if err := Web(w2.Env, []string{"link", "y.example"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(cfg2); string(b) != linkBlock("", "y.example", "") {
		t.Errorf("%q", b)
	}
}

func TestWebLinkRefusals(t *testing.T) {
	for _, bad := range []string{"-oProxyCommand=x", "a b", "h\nProxyCommand x", "u@", "x;id", "@h", "h_x.example"} {
		w, cfg := linkEnv(t)
		if err := Web(w.Env, []string{"link", bad}); err == nil || len(w.calls) != 0 {
			t.Errorf("%q: %v", bad, err)
		}
		if _, err := os.Stat(cfg); err == nil {
			t.Errorf("%q: written", bad)
		}
	}
	w, _ := linkEnv(t)
	if err := Web(w.Env, []string{"link"}); err == nil || !strings.Contains(err.Error(), "Usage") {
		t.Error(err)
	}
	if err := Web(w.Env, []string{"link", "a", "b"}); err == nil || !strings.Contains(err.Error(), "Usage") {
		t.Error(err)
	}
	if err := Web(w.Env, []string{"link", "a", "--bad"}); err == nil || !strings.Contains(err.Error(), "Unknown flag") {
		t.Error(err)
	}
	// --cloudflare without cloudflared.
	w, cfg := linkEnv(t)
	if err := Web(w.Env, []string{"link", "h.example", "--cloudflare"}); err == nil || !strings.Contains(err.Error(), "cloudflared isn't installed") || len(w.calls) != 0 {
		t.Errorf("%v", err)
	}
	if _, err := os.Stat(cfg); err == nil {
		t.Error("written")
	}
	// A cloudflared path a shell would expand (Windows: what cmd would expand, or a quote).
	for _, p := range []string{"/opt/a$(id)/cloudflared", "/opt/a\"b/cloudflared", "/opt/100%h/cloudflared", "/opt/a`id`/cloudflared"} {
		w, _ := linkEnv(t)
		w.LookPath = func(n string) (string, error) {
			if n == "cloudflared" {
				return p, nil
			}
			return "/usr/bin/ssh", nil
		}
		if err := Web(w.Env, []string{"link", "h.example", "--cloudflare"}); err == nil || !strings.Contains(err.Error(), "Unusual cloudflared path") {
			t.Errorf("%q: %v", p, err)
		}
	}
	for p, ok := range map[string]bool{`C:\Tools\a"b\cloudflared.exe`: false, `C:\Tools\100%PATH%\cloudflared.exe`: false,
		`C:\Tools\a$b (x86)\cloudflared.exe`: true} {
		w, _ := linkEnv(t)
		w.GOOS = "windows"
		w.LookPath = func(n string) (string, error) {
			if n == "cloudflared" {
				return p, nil
			}
			return "/usr/bin/ssh", nil
		}
		err := Web(w.Env, []string{"link", "h.example", "--cloudflare"})
		if refused := err != nil && strings.Contains(err.Error(), "Unusual cloudflared path"); refused == ok {
			t.Errorf("Windows %q: %v", p, err)
		}
	}
}

func TestWebLinkWindows(t *testing.T) {
	w := newWebEnv(t)
	w.GOOS = "windows"
	profile := t.TempDir()
	w.vars["USERPROFILE"] = profile
	pf := t.TempDir() // stands for C:\Program Files (x86)
	w.vars["ProgramFiles(x86)"] = pf
	cf := filepath.Join(pf, "cloudflared", "cloudflared.exe")
	w.LookPath = func(n string) (string, error) {
		if n == "ssh" {
			return `C:\Windows\System32\OpenSSH\ssh.exe`, nil
		}
		return "", errors.New("not found")
	}
	// cloudflared from where its installer puts it.
	os.MkdirAll(filepath.Dir(cf), 0o700)
	os.WriteFile(cf, nil, 0o600)
	err := Web(w.Env, []string{"link", "ana@pc.example", "--cloudflare"})
	if err != nil {
		t.Fatalf("%v %s", err, w.all(err))
	}
	b, _ := os.ReadFile(filepath.Join(profile, ".ssh", "config"))
	if !strings.Contains(string(b), "    ProxyCommand \""+cf+"\" access ssh --hostname %h\n") {
		t.Errorf("%s", b)
	}
	if w.calls[0][0] != `C:\Windows\System32\OpenSSH\ssh.exe` {
		t.Errorf("%q", w.calls)
	}
}

// Maintenance is "try later" (75), never "your session has ended"; and a failure that may pass
// keeps the session received from the other computer.
func TestWebDuringMaintenance(t *testing.T) {
	w := newWebEnv(t)
	w.found, w.foundErr = webLogin(akUID, time.Hour), nil
	w.p.code, w.p.answer, w.p.maintenance = 401, `{}`, true
	err := Web(w.Env, []string{"keepalive"})
	if webExitCode(err) != 75 || !strings.Contains(err.Error(), "maintenance") {
		t.Errorf("keepalive: %d %v", webExitCode(err), err)
	}
	for _, c := range []struct {
		code        int
		maintenance bool
		exit        int
		kept        bool
	}{{401, true, 75, true}, {503, false, 75, true}, {401, false, 4, false}} {
		if err := config.WriteFile(w.webSessionFile(), []byte(webLogin(akUID, time.Hour)+"\n")); err != nil {
			t.Fatal(err)
		}
		w.p.code, w.p.maintenance = c.code, c.maintenance
		err := Web(w.Env, []string{"pull"})
		_, st := os.Stat(w.webSessionFile())
		if webExitCode(err) != c.exit || (st == nil) != c.kept {
			t.Errorf("%+v: exit %d (%v), kept %v", c, webExitCode(err), err, st == nil)
		}
	}
}
