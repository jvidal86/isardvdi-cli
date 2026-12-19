package commands

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jvidal86/isardvdi-cli/internal/api"
)

const (
	depID     = "d0000000-0000-4000-8000-000000000001"
	studentID = "e0000000-0000-4000-8000-000000000002"
	bastionID = "b0000000-0000-4000-8000-000000000003"
)

// portal is a fake IsardVDI that remembers requests. After a PUT .../start, each later poll of a
// desktop list takes the next answer of script (status, ip; "503"/"403" as status = that HTTP
// error); the last one repeats.
type portal struct {
	mu       sync.Mutex
	requests []string
	started  bool
	script   [][2]string
}

func (p *portal) step() (status, ip string) {
	if !p.started {
		return "Stopped", ""
	}
	s := p.script[0]
	if len(p.script) > 1 {
		p.script = p.script[1:]
	}
	return s[0], s[1]
}

func desktopJSON(id, name, status, ip, user string) string {
	ipv := "null"
	if ip != "" {
		ipv = `"` + ip + `"`
	}
	u := ""
	if user != "" {
		u = `,"user_name":"` + user + `","group_name":"ASIX1"`
	}
	return fmt.Sprintf(`{"id":"%s","name":"%s","status":"%s","ip":%s%s}`, id, name, status, ipv, u)
}

func (p *portal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.requests = append(p.requests, r.Method+" "+r.URL.Path)
	poll := func(render func(status, ip string) string) {
		st, addr := p.step()
		switch st {
		case "503", "403":
			http.Error(w, `{"error":"x"}`, map[string]int{"503": 503, "403": 403}[st])
		default:
			fmt.Fprint(w, render(st, addr))
		}
	}
	switch {
	case r.Method == "PUT" && strings.HasSuffix(r.URL.Path, "/start"):
		p.started = true
		fmt.Fprint(w, "{}")
	case r.Method == "PUT" && strings.HasSuffix(r.URL.Path, "/stop"):
		fmt.Fprint(w, "{}")
	case r.URL.Path == "/api/v4/items/desktops":
		poll(func(st, addr string) string {
			return `{"desktops":[` + desktopJSON(idA, "Linux Lab", st, addr, "") + `,` +
				desktopJSON(idB, "Windows Lab", "Stopped", "", "") + `]}`
		})
	case r.URL.Path == "/api/v4/items/deployments":
		fmt.Fprint(w, `{"deployments":[{"id":"`+depID+`","name":"ASIX1 Linux"}]}`)
	case r.URL.Path == "/api/v4/item/deployment/"+depID+"/videowall":
		poll(func(st, addr string) string {
			return `{"desktops":[` + desktopJSON(studentID, "Linux", st, addr, "Ana Puig") + `]}`
		})
	case r.URL.Path == "/api/v4/items/bastions":
		fmt.Fprint(w, `[{"id":"`+bastionID+`","desktop_id":"`+idA+`"}]`)
	default:
		http.NotFound(w, r)
	}
}

func (p *portal) count(req string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, r := range p.requests {
		if r == req {
			n++
		}
	}
	return n
}

// powerEnv: an Env on the fake portal, with a fake clock that Sleep advances.
func powerEnv(t *testing.T, p *portal, vars map[string]string) (*Env, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	srv := httptest.NewTLSServer(p)
	t.Cleanup(srv.Close)
	cl := api.New(srv.URL, staticCreds{})
	cl.HTTP = srv.Client()
	now := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	var out, errb bytes.Buffer
	return &Env{Out: &out, Err: &errb, Dir: t.TempDir(), HTTP: cl,
		Getenv: func(k string) string { return vars[k] },
		Now:    func() time.Time { return now },
		Sleep:  func(d time.Duration) { now = now.Add(d) },
	}, &out, &errb
}

func TestStartOwnWaitsForIP(t *testing.T) {
	p := &portal{script: [][2]string{{"Starting", ""}, {"Starting", ""}, {"Started", ""}, {"Started", "10.2.0.5"}}}
	e, out, errb := powerEnv(t, p, nil)
	if err := Start(e, []string{"linux"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Started: ip=10.2.0.5") || p.count("PUT /api/v4/item/desktop/"+idA+"/start") != 1 {
		t.Errorf("out %q, requests %v", out, p.requests)
	}
	if !strings.Contains(errb.String(), "state=Starting ip=null") || !strings.Contains(errb.String(), "state=Started ip=null") {
		t.Errorf("progress %q", errb)
	}
	if !strings.Contains(out.String(), "waiting up to 180 s") {
		t.Errorf("out %q", out)
	}
}

func TestStartStudentWaitsForStartedOnly(t *testing.T) {
	p := &portal{script: [][2]string{{"Starting", ""}, {"Started", ""}}}
	e, out, _ := powerEnv(t, p, nil)
	if err := Start(e, []string{"asix1", "ana"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Started: ip=null") || p.count("PUT /api/v4/item/desktop/"+studentID+"/start") != 1 {
		t.Errorf("out %q, requests %v", out, p.requests)
	}
}

func TestStartTimeout(t *testing.T) {
	p := &portal{script: [][2]string{{"Starting", ""}}}
	e, _, errb := powerEnv(t, p, map[string]string{"ISARDVDI_START_TIMEOUT": "25"})
	err := Start(e, []string{"linux"})
	if err == nil || !strings.Contains(err.Error(), "Timed out after 25 s") {
		t.Fatalf("err %v", err)
	}
	// One line when the state changes, then one every 10 s: [0s], [10s], [20s].
	if n := strings.Count(errb.String(), "state=Starting"); n != 3 {
		t.Errorf("%d progress lines:\n%s", n, errb)
	}
}

func TestStartWaitsOutServerErrors(t *testing.T) {
	p := &portal{script: [][2]string{{"503", ""}, {"503", ""}, {"Started", "10.2.0.5"}}}
	e, out, _ := powerEnv(t, p, nil)
	if err := Start(e, []string{idA}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "ip=10.2.0.5") {
		t.Errorf("out %q", out)
	}
}

func TestStartStopsOnClientError(t *testing.T) {
	p := &portal{script: [][2]string{{"Starting", ""}, {"403", ""}, {"Started", "10.2.0.5"}}}
	e, _, _ := powerEnv(t, p, nil)
	err := Start(e, []string{"linux"})
	if err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("err %v", err)
	}
}

func TestStartBadTimeoutSendsNothing(t *testing.T) {
	for _, v := range []string{"abc", "0", "-5", "1e3"} {
		p := &portal{}
		e, _, _ := powerEnv(t, p, map[string]string{"ISARDVDI_START_TIMEOUT": v})
		if err := Start(e, []string{"linux"}); err == nil || !strings.Contains(err.Error(), "ISARDVDI_START_TIMEOUT") {
			t.Errorf("%s: err %v", v, err)
		}
		if p.count("PUT /api/v4/item/desktop/"+idA+"/start") != 0 {
			t.Errorf("%s: start sent", v)
		}
	}
}

func TestStartBastionIDUsesItsDesktop(t *testing.T) {
	p := &portal{script: [][2]string{{"Started", "10.2.0.5"}}}
	e, _, errb := powerEnv(t, p, nil)
	if err := Start(e, []string{bastionID}); err != nil {
		t.Fatal(err)
	}
	if p.count("PUT /api/v4/item/desktop/"+idA+"/start") != 1 || !strings.Contains(errb.String(), "bastion SSH id") {
		t.Errorf("requests %v, err %q", p.requests, errb)
	}
}

func TestStartUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"a", "b", "c"}} {
		e, _, _ := powerEnv(t, &portal{}, nil)
		if err := Start(e, args); err == nil || !strings.HasPrefix(err.Error(), "Usage: isardvdi start") {
			t.Errorf("%v: %v", args, err)
		}
	}
}

func TestStop(t *testing.T) {
	p := &portal{}
	e, out, _ := powerEnv(t, p, nil)
	if err := Stop(e, []string{"windows"}); err != nil {
		t.Fatal(err)
	}
	if p.count("PUT /api/v4/item/desktop/"+idB+"/stop") != 1 || strings.Contains(out.String(), "Force") {
		t.Errorf("requests %v, out %q", p.requests, out)
	}
}

func TestStopForceAsksTwice(t *testing.T) {
	p := &portal{}
	e, out, _ := powerEnv(t, p, nil)
	if err := Stop(e, []string{"--force", "asix1", "ana"}); err != nil {
		t.Fatal(err)
	}
	if p.count("PUT /api/v4/item/desktop/"+studentID+"/stop") != 2 || !strings.Contains(out.String(), "Force-stop re-issued") {
		t.Errorf("requests %v, out %q", p.requests, out)
	}
}

func TestStopFlagsAndUsage(t *testing.T) {
	for args, want := range map[string]string{"-f linux": "Unknown flag: -f", "--force": "Usage: isardvdi stop", "": "Usage"} {
		p := &portal{}
		e, _, _ := powerEnv(t, p, nil)
		err := Stop(e, strings.Fields(args))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", args, err)
		}
		for _, r := range p.requests {
			if strings.HasPrefix(r, "PUT") {
				t.Errorf("%q: sent %s", args, r)
			}
		}
	}
}

func TestStatusOfAStudent(t *testing.T) {
	p := &portal{}
	routes := http.NewServeMux()
	routes.Handle("/", p)
	routes.HandleFunc("/api/v4/item/desktop/"+studentID+"/get-info", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"id":"`+studentID+`","name":"Linux","status":"Stopped","interfaces":{}}`)
	})
	srv := httptest.NewTLSServer(routes)
	t.Cleanup(srv.Close)
	e, out, _ := powerEnv(t, p, nil)
	e.HTTP = api.New(srv.URL, staticCreds{})
	e.HTTP.HTTP = srv.Client()
	if err := Status(e, []string{"asix1", "ana"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"student": "Ana Puig"`) || !strings.Contains(out.String(), `"status": "Stopped"`) {
		t.Errorf("%s", out)
	}
}
