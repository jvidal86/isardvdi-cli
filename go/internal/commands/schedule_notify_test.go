package commands

// Phone pushes through ntfy (tests/test_ntfy.sh): what is sent, what is refused, and that the
// topic and the token (the secrets) never reach a command line or the output. Every push goes to
// an httptest server; the real ntfy.conf is never read (the settings folder is a temp dir).

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"testing"
)

const ntfyTopic = "testpc-isardvdi-secrettopic123"

// fakeNtfy records each push as "Title|body|Priority" and its headers.
type fakeNtfy struct {
	mu      sync.Mutex
	pushes  []string
	headers []http.Header
	status  int
	srv     *httptest.Server
}

func (f *fakeNtfy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.pushes = append(f.pushes, r.Header.Get("Title")+"|"+string(b)+"|"+r.Header.Get("Priority"))
	f.headers = append(f.headers, r.Header.Clone())
	st := f.status
	f.mu.Unlock()
	if r.Method != "POST" || r.URL.Path != "/"+ntfyTopic {
		http.Error(w, "bad request", 400)
		return
	}
	if st != 0 {
		w.WriteHeader(st)
	}
}

func (f *fakeNtfy) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.pushes) }
func (f *fakeNtfy) last() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.pushes) == 0 {
		return ""
	}
	return f.pushes[len(f.pushes)-1]
}
func (f *fakeNtfy) all() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.pushes, "\n")
}

func ntfyConfWrite(t *testing.T, e *Env, lines ...string) {
	t.Helper()
	os.MkdirAll(e.Dir, 0o700)
	if err := os.WriteFile(e.ntfyFile(), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	os.Chmod(e.ntfyFile(), 0o600)
}

// schedNtfy: an https ntfy server for e, configured in e's ntfy.conf.
func schedNtfy(t *testing.T, e *Env) *fakeNtfy {
	t.Helper()
	f := &fakeNtfy{}
	f.srv = httptest.NewTLSServer(f)
	t.Cleanup(f.srv.Close)
	old := ntfyTransport
	ntfyTransport = f.srv.Client().Transport
	t.Cleanup(func() { ntfyTransport = old })
	ntfyConfWrite(t, e, "NTFY_URL="+f.srv.URL+"/"+ntfyTopic)
	return f
}

// ntfyEnv: an Env that fails the test if any program is run.
func ntfyEnv(t *testing.T) *schedT {
	s := schedEnv(t, "linux", map[string]string{"DISPLAY": ""})
	s.e.Exec = func(c *exec.Cmd) error {
		t.Errorf("a program was run: %v", c.Args)
		return nil
	}
	return s
}

func TestNtfyNoConfig(t *testing.T) {
	s := ntfyEnv(t)
	f := schedNtfy(t, s.e)
	os.Remove(s.e.ntfyFile())
	s.e.ntfyPush("IsardVDI: t-aso", "FAILED", "high")
	if f.count() != 0 || s.errb.Len() != 0 {
		t.Errorf("no file: nothing sent, nothing said: %d %q", f.count(), s.errb)
	}
}

func TestNtfyPush(t *testing.T) {
	s := ntfyEnv(t)
	f := schedNtfy(t, s.e)
	s.e.ntfyPush("IsardVDI: t-aso", "FAILED to start the desktops. No connection to the portal.", "high")
	if f.last() != "IsardVDI: t-aso|FAILED to start the desktops. No connection to the portal.|high" || s.errb.Len() != 0 {
		t.Errorf("sent: body, title, priority: %q %q", f.last(), s.errb)
	}
	if h := f.headers[0]; h.Get("Tags") != "warning" || h.Get("Authorization") != "" {
		t.Errorf("headers %v", h)
	}
	s.e.ntfyPush("t", "x", "")
	if !strings.HasSuffix(f.last(), "|high") {
		t.Errorf("default priority high: %q", f.last())
	}

	// Quotes stripped; the token goes in a header.
	ntfyConfWrite(t, s.e, "NTFY_URL='"+f.srv.URL+"/"+ntfyTopic+"'", `NTFY_TOKEN="tk_abc123DEF"`+"\r")
	s.e.ntfyPush("t", "x", "high")
	if f.count() != 3 || f.headers[2].Get("Authorization") != "Bearer tk_abc123DEF" {
		t.Errorf("token header: %v", f.headers[len(f.headers)-1])
	}

	// Plain http on localhost only.
	plain := &fakeNtfy{}
	ps := httptest.NewServer(plain)
	defer ps.Close()
	ntfyTransport = nil
	ntfyConfWrite(t, s.e, "NTFY_URL="+ps.URL+"/"+ntfyTopic)
	s.e.ntfyPush("t", "x", "high")
	if plain.count() != 1 {
		t.Errorf("plain http on 127.0.0.1: %q", s.errb)
	}
}

func TestNtfyRefusedSettings(t *testing.T) {
	s := ntfyEnv(t)
	f := schedNtfy(t, s.e)
	for _, bad := range []string{"http://ntfy.sh/" + ntfyTopic, "https://ntfy.sh/", "https://ntfy.sh/a/b",
		`https://evil.example/x"; -o /tmp/x`, "ftp://ntfy.sh/t", "https://ntfy.sh/" + ntfyTopic + "?x=1", "http://localhost.evil.example/" + ntfyTopic} {
		ntfyConfWrite(t, s.e, "NTFY_URL="+bad)
		s.errb.Reset()
		s.e.ntfyPush("t", "x", "high")
		if f.count() != 0 || !strings.Contains(s.errb.String(), "must be https") {
			t.Errorf("NTFY_URL %q: sent, or not said why: %q", bad, s.errb)
		}
	}
	ntfyConfWrite(t, s.e, "NTFY_URL="+f.srv.URL+"/"+ntfyTopic, `NTFY_TOKEN=abc"; url = "https://evil`)
	s.errb.Reset()
	s.e.ntfyPush("t", "x", "high")
	if f.count() != 0 || !strings.Contains(s.errb.String(), "not an ntfy token") {
		t.Errorf("a bad token: %q", s.errb)
	}
}

func TestNtfyNeverFailsAndNeverLeaks(t *testing.T) {
	s := ntfyEnv(t)
	f := schedNtfy(t, s.e)
	ntfyConfWrite(t, s.e, "NTFY_URL="+f.srv.URL+"/"+ntfyTopic, "NTFY_TOKEN=tk_secret999")
	f.status = 500
	s.e.ntfyPush("t", "x", "high")
	if !strings.Contains(s.errb.String(), "ntfy push failed") {
		t.Errorf("server error: says so: %q", s.errb)
	}
	// No server at all.
	closed := httptest.NewTLSServer(http.NotFoundHandler())
	closed.Close()
	ntfyConfWrite(t, s.e, "NTFY_URL="+closed.URL+"/"+ntfyTopic, "NTFY_TOKEN=tk_secret999")
	s.e.ntfyPush("t", "x", "high")
	if out := s.errb.String(); !strings.Contains(out, "ntfy push failed (no connection") || strings.Contains(out, ntfyTopic) || strings.Contains(out, "tk_secret") {
		t.Errorf("no connection: says so, without the topic or token: %q", out)
	}

	// A redirect is not followed: the push reaches NTFY_URL only.
	other := &fakeNtfy{}
	os2 := httptest.NewTLSServer(other)
	defer os2.Close()
	redir := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, os2.URL+"/"+ntfyTopic, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	ntfyTransport = redir.Client().Transport
	ntfyConfWrite(t, s.e, "NTFY_URL="+redir.URL+"/"+ntfyTopic, "NTFY_TOKEN=tk_secret999")
	s.errb.Reset()
	s.e.ntfyPush("t", "x", "high")
	if other.count() != 0 || !strings.Contains(s.errb.String(), "HTTP 307") {
		t.Errorf("redirect followed (%d), or not said: %q", other.count(), s.errb)
	}

	// A file other users can read is made private, then used.
	ntfyTransport = f.srv.Client().Transport
	f.status = 0
	ntfyConfWrite(t, s.e, "NTFY_URL="+f.srv.URL+"/"+ntfyTopic)
	os.Chmod(s.e.ntfyFile(), 0o644)
	n := f.count()
	s.e.ntfyPush("t", "x", "high")
	if fi, _ := os.Stat(s.e.ntfyFile()); (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) || f.count() != n+1 { // Windows has no mode bits
		t.Errorf("made private (%v) and used", fi.Mode())
	}
}

func TestSchedTestPush(t *testing.T) {
	s := schedEnv(t, "linux", nil)
	old := hostName
	hostName = func() (string, error) { return "jordi-pc.local", nil }
	defer func() { hostName = old }()
	err := s.run("test-push")
	if err == nil || !strings.Contains(err.Error(), "NTFY_URL=https://ntfy.sh/jordi-pc-isardvdi-") {
		t.Errorf("no config: says how to make one: %v", err)
	}
	f := schedNtfy(t, s.e)
	if err := s.run("test-push"); err != nil {
		t.Fatal(err)
	}
	if f.last() != "IsardVDI: test|Test from jordi-pc: failed class starts will look like this.|default" {
		t.Errorf("push %q", f.last())
	}
	if len(s.w.notify) != 1 || s.w.notify[0] != "IsardVDI: test|Test: failed class starts are also pushed to your phone (ntfy).|normal" {
		t.Errorf("notification %v", s.w.notify)
	}
	if !strings.Contains(s.out.String(), "Sent. If the phone shows nothing") || strings.Contains(s.out.String()+s.errb.String(), ntfyTopic) {
		t.Errorf("out %q err %q", s.out, s.errb)
	}
	if err := s.run("test-push", "x"); err == nil {
		t.Error("extra argument accepted")
	}
}
