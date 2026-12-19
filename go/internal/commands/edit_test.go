package commands

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jvidal86/isardvdi-cli/internal/api"
)

// editPortal is a fake IsardVDI for rename and extend. Desktop idA is yours, studentID is Ana's
// in deployment depID. A stop turns idA to Stopping, then Stopped at the next poll (unless
// stuck); a start turns it to Started with an IP. edit is refused unless idA is stopped, as on
// the real server.
type editPortal struct {
	mu       sync.Mutex
	state    string
	stuck    bool   // a stop never finishes
	extend   string // extend-timeout answer: "" ok, else "STATUS CODE" (e.g. "428 desktop_not_started")
	shutdown string // idA's scheduled.shutdown
	calls    []string
	bodies   []string
}

func (p *editPortal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	b, _ := io.ReadAll(r.Body)
	base := "/api/v4/item/desktop/"
	if r.Method == "PUT" {
		p.calls = append(p.calls, strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, base+idA), base+studentID))
		p.bodies = append(p.bodies, string(b))
	}
	switch {
	case r.Method == "PUT" && strings.HasSuffix(r.URL.Path, "/stop"):
		p.state = "Stopping"
		fmt.Fprint(w, "{}")
	case r.Method == "PUT" && strings.HasSuffix(r.URL.Path, "/start"):
		p.state = "Started"
		fmt.Fprint(w, "{}")
	case r.Method == "PUT" && strings.HasSuffix(r.URL.Path, "/edit"):
		if p.state != "Stopped" && p.state != "Failed" {
			http.Error(w, `{"description_code":"desktop_not_stopped"}`, 428)
			return
		}
		fmt.Fprint(w, "{}")
	case r.Method == "PUT" && strings.HasSuffix(r.URL.Path, "/extend-timeout"):
		if p.extend != "" {
			var st int
			var code string
			fmt.Sscan(p.extend, &st, &code)
			body := `{"error":"x"}`
			if code != "-" {
				body = `{"error":"precondition_required","description_code":"` + code + `"}`
			}
			http.Error(w, body, st)
			return
		}
		p.shutdown = "2026-12-17T11:30+0000"
		fmt.Fprint(w, `{"id":"x"}`)
	case r.URL.Path == "/api/v4/items/desktops":
		if p.state == "Stopping" && !p.stuck {
			defer func() { p.state = "Stopped" }()
		}
		ip := ""
		if p.state == "Started" {
			ip = "10.2.0.9"
		}
		d := desktopJSON(idA, "Linux Lab", p.state, ip, "")
		if p.shutdown != "" {
			d = strings.TrimSuffix(d, "}") + `,"scheduled":{"shutdown":"` + p.shutdown + `"}}`
		}
		fmt.Fprint(w, `{"desktops":[`+d+`]}`)
	case r.URL.Path == "/api/v4/items/deployments":
		fmt.Fprint(w, `{"deployments":[{"id":"`+depID+`","name":"ASIX1 Linux"}]}`)
	case r.URL.Path == "/api/v4/item/deployment/"+depID+"/videowall":
		fmt.Fprint(w, `{"desktops":[`+desktopJSON(studentID, "Linux", "Started", "", "Ana Puig")+`]}`)
	case r.URL.Path == "/api/v4/items/bastions":
		fmt.Fprint(w, `[]`)
	default:
		http.NotFound(w, r)
	}
}

func (p *editPortal) puts() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strings.Join(p.calls, " ")
}

func editEnv(t *testing.T, p *editPortal, vars map[string]string) (*Env, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	srv := httptest.NewTLSServer(p)
	t.Cleanup(srv.Close)
	cl := api.New(srv.URL, staticCreds{})
	cl.HTTP = srv.Client()
	// The clock is in UTC+1, so shutdown times must be converted from the server's UTC.
	now := time.Date(2026, 12, 17, 9, 0, 0, 0, time.FixedZone("CET", 3600))
	var out, errb bytes.Buffer
	return &Env{Out: &out, Err: &errb, Dir: t.TempDir(), HTTP: cl,
		Getenv: func(k string) string { return vars[k] },
		Now:    func() time.Time { return now },
		Sleep:  func(d time.Duration) { now = now.Add(d) },
	}, &out, &errb
}

func TestRenameNamesAreCheckedFirst(t *testing.T) {
	for _, n := range []string{"Ubuntu/athena", "abc", strings.Repeat("a", 51), "x;id", "two\nlines", "Màquina d'en Joan"} {
		p := &editPortal{state: "Stopped"}
		e, _, _ := editEnv(t, p, nil)
		if err := Rename(e, []string{"linux", n}); err == nil || !strings.Contains(err.Error(), "Invalid name") {
			t.Errorf("%q: %v", n, err)
		}
		if p.puts() != "" {
			t.Errorf("%q: sent %s", n, p.puts())
		}
	}
}

func TestRenameStopped(t *testing.T) {
	for _, st := range []string{"Stopped", "Failed"} {
		for _, flags := range [][]string{nil, {"--restart"}} {
			p := &editPortal{state: st}
			e, out, _ := editEnv(t, p, nil)
			if err := Rename(e, append([]string{"linux", "Màquina àèìòù"}, flags...)); err != nil {
				t.Fatalf("%s %v: %v", st, flags, err)
			}
			// Only the name is sent, and a stopped desktop stays stopped, even with --restart.
			if p.puts() != "/edit" || p.bodies[0] != `{"name":"Màquina àèìòù"}` {
				t.Errorf("%s %v: %s %v", st, flags, p.puts(), p.bodies)
			}
			if !strings.Contains(out.String(), `Renamed `+idA+` to "Màquina àèìòù".`) {
				t.Errorf("out %q", out)
			}
		}
	}
}

func TestRenameRunningNeedsRestart(t *testing.T) {
	p := &editPortal{state: "Started"}
	e, _, _ := editEnv(t, p, nil)
	err := Rename(e, []string{"linux", "athena box"})
	if err == nil || !strings.Contains(err.Error(), "--restart") || !strings.Contains(err.Error(), "Desktop is Started") {
		t.Fatalf("err %v", err)
	}
	if p.puts() != "" {
		t.Errorf("sent %s", p.puts())
	}
}

func TestRenameRestart(t *testing.T) {
	p := &editPortal{state: "Started"}
	e, out, errb := editEnv(t, p, nil)
	if err := Rename(e, []string{"--restart", "linux", "athena box"}); err != nil {
		t.Fatal(err)
	}
	if p.puts() != "/stop /edit /start" {
		t.Errorf("order: %s", p.puts())
	}
	if !strings.Contains(out.String(), "Started again: ip=10.2.0.9") || !strings.Contains(errb.String(), "Stopping "+idA) {
		t.Errorf("out %q err %q", out, errb)
	}
}

func TestRenameNeverEditsADesktopThatDidNotStop(t *testing.T) {
	p := &editPortal{state: "Started", stuck: true}
	e, _, _ := editEnv(t, p, map[string]string{"ISARDVDI_START_TIMEOUT": "10"})
	err := Rename(e, []string{"linux", "athena box", "--restart"})
	if err == nil || !strings.Contains(err.Error(), "nothing was renamed") {
		t.Fatalf("err %v", err)
	}
	if p.puts() != "/stop" {
		t.Errorf("sent %s", p.puts())
	}
}

func TestRenameUsage(t *testing.T) {
	for args, want := range map[string]string{
		"linux":                  "Usage: isardvdi rename",
		"":                       "Usage: isardvdi rename",
		"linux athena --force":   "Unknown flag: --force",
		"linux athena extra one": "Too many arguments",
	} {
		p := &editPortal{state: "Stopped"}
		e, _, _ := editEnv(t, p, nil)
		if err := Rename(e, strings.Fields(args)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", args, err)
		}
		if p.puts() != "" {
			t.Errorf("%q: sent %s", args, p.puts())
		}
	}
}

func TestExtendShowsTheNewTimeInLocalTime(t *testing.T) {
	p := &editPortal{state: "Started", shutdown: "2026-12-17T10:30+0000"}
	e, out, _ := editEnv(t, p, nil)
	if err := Extend(e, []string{"linux"}); err != nil {
		t.Fatal(err)
	}
	// 11:30 UTC is 12:30 on the CET clock.
	if p.puts() != "/extend-timeout" || !strings.Contains(out.String(), "Auto-shutdown extended: 2026-12-17 12:30") {
		t.Errorf("%s, out %q", p.puts(), out)
	}
}

func TestExtendAStudent(t *testing.T) {
	p := &editPortal{state: "Stopped"}
	e, out, _ := editEnv(t, p, nil)
	if err := Extend(e, []string{"asix1", "ana"}); err != nil {
		t.Fatal(err)
	}
	// Ana's record carries no shutdown time: say it worked without one.
	if p.puts() != "/extend-timeout" || !strings.Contains(out.String(), "Auto-shutdown extended for "+studentID) {
		t.Errorf("%s, out %q", p.puts(), out)
	}
}

func TestExtendRefusals(t *testing.T) {
	for answer, want := range map[string]string{
		"428 desktop_not_started":            "Can't extend: the desktop is not started.",
		"428 desktop_no_scheduled_shutdown":  "no auto-shutdown timer",
		"428 desktop_no_timeout_rule":        "no auto-shutdown rule",
		"403 desktop_extend_not_allowed":     "administrator's policy",
		"428 desktop_max_extensions_reached": "maximum number of extensions",
		"428 desktop_extend_time_too_short":  "Ask the administrator",
		"404 -":                              "Couldn't extend the auto-shutdown timer. HTTP 404",
		"428 something_new":                  "something_new",
	} {
		p := &editPortal{state: "Started", extend: answer}
		e, _, _ := editEnv(t, p, nil)
		if err := Extend(e, []string{"linux"}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", answer, err)
		}
	}
}

func TestExtendServerErrorStaysTemporary(t *testing.T) {
	p := &editPortal{state: "Started", extend: "503 -"}
	e, _, _ := editEnv(t, p, nil)
	err := Extend(e, []string{"linux"})
	var he *api.HTTPError
	if err == nil || !errors.As(err, &he) || !he.Temporary() {
		t.Errorf("a 503 must keep exit code 75 (worth retrying): %v", err)
	}
}

func TestExtendUsage(t *testing.T) {
	e, _, _ := editEnv(t, &editPortal{}, nil)
	if err := Extend(e, nil); err == nil || !strings.HasPrefix(err.Error(), "Usage: isardvdi extend") {
		t.Errorf("%v", err)
	}
}

// The time with seconds and an offset without a colon, as date -d reads it in bash.
func TestExtendReadsSecondsWithAnOffset(t *testing.T) {
	p := &editPortal{state: "Started", shutdown: "2026-12-17T10:30:00+0000"}
	e, out, _ := editEnv(t, p, nil)
	if err := Extend(e, []string{"linux"}); err != nil || !strings.Contains(out.String(), "Auto-shutdown extended: 2026-12-17 12:30") {
		t.Errorf("%v, out %q", err, out)
	}
}
