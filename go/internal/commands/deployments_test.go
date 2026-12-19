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
	"github.com/jvidal86/isardvdi-cli/internal/tty"
)

// Ids of the class fake (tests/test_deployment.sh's).
const (
	clsD1   = "d1111111-1111-1111-1111-111111111111"
	clsD2   = "d2222222-2222-2222-2222-222222222222"
	clsS1   = "51111111-1111-1111-1111-111111111111"
	clsS2   = "52222222-2222-2222-2222-222222222222"
	clsS3   = "53333333-3333-3333-3333-333333333333"
	clsMine = "a1111111-1111-1111-1111-111111111111"
	clsTG   = "7a111111-1111-1111-1111-111111111111"
)

// classAPI is a fake IsardVDI for deployment, students, bastion, media and template. Each call
// is logged as "METHOD PATH BODY". routes maps "METHOD PATH" to an answer; an answer starting
// "HTTP nnn " is that error status with the rest as body. hook, when set, answers first
// (ok=false: fall through). Anything else: GET 404, PUT/POST "{}".
type classAPI struct {
	mu     sync.Mutex
	calls  []string
	routes map[string]string
	hook   func(method, path, body string) (string, bool)
}

func (f *classAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.calls = append(f.calls, strings.TrimSpace(r.Method+" "+r.URL.Path+" "+string(b)))
	hook := f.hook
	ans, ok := f.routes[r.Method+" "+r.URL.Path]
	f.mu.Unlock()
	if hook != nil {
		if a, hit := hook(r.Method, r.URL.Path, string(b)); hit {
			ans, ok = a, true
		}
	}
	if !ok {
		if r.Method == "GET" {
			http.NotFound(w, r)
			return
		}
		ans = "{}"
	}
	var st int
	if n, _ := fmt.Sscanf(ans, "HTTP %d ", &st); n == 1 {
		w.WriteHeader(st)
		ans = ans[len(fmt.Sprintf("HTTP %d ", st)):]
	}
	fmt.Fprint(w, ans)
}

func (f *classAPI) set(route, answer string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes[route] = answer
}

// writes: the PUT and POST calls, one per line.
func (f *classAPI) writes() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		if !strings.HasPrefix(c, "GET ") {
			out = append(out, c)
		}
	}
	return strings.Join(out, "\n")
}

func (f *classAPI) count(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func newClassAPI() *classAPI {
	return &classAPI{routes: map[string]string{
		"GET /api/v4/items/deployments": `{"deployments":[{"id":"` + clsD1 + `","name":"Ubuntu 24 server ASIX.1","total_users":3,"total_desktops":3,"started_desktops":1},` +
			`{"id":"` + clsD2 + `","name":"Ubuntu 26 Server ASIX2","co_owner":true}]}`,
		"GET /api/v4/item/deployment/" + clsD1 + "/videowall": `{"desktops":[
			{"id":"` + clsS1 + `","user_name":"Abdellah A","group_name":"26-27_ASIX1","status":"Started","ip":"10.2.132.67"},
			{"id":"` + clsS2 + `","user_name":"Alex E","group_name":"26-27_ASIX1","status":"Stopped","ip":null},
			{"id":"` + clsS3 + `","user_name":"Teacher T","group_name":"docents","status":"Stopped","ip":null}]}`,
		"GET /api/v4/item/deployment/" + clsD2 + "/videowall": `{"desktops":[]}`,
		"GET /api/v4/items/desktops":                          `{"desktops":[{"id":"` + clsMine + `","name":"coolify","status":"Started","ip":"10.2.0.9"}]}`,
		"GET /api/v4/items/bastions":                          `[]`,
	}}
}

// classEnv: an Env on f with a fake clock that Sleep advances. Confirm fails the test unless
// the test sets its own.
func classEnv(t *testing.T, f *classAPI, vars map[string]string) (*Env, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	cl := api.New(srv.URL, staticCreds{})
	cl.HTTP = srv.Client()
	now := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	var out, errb bytes.Buffer
	return &Env{Out: &out, Err: &errb, Dir: t.TempDir(), HTTP: cl,
		Getenv: func(k string) string { return vars[k] },
		Now:    func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
		Sleep:  func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() },
		Confirm: func(q string) (bool, error) {
			t.Errorf("unexpected question: %s", q)
			return false, errors.New("no")
		},
		GOOS: "linux",
	}, &out, &errb
}

func yesConfirm(asked *[]string) func(string) (bool, error) {
	return func(q string) (bool, error) { *asked = append(*asked, q); return true, nil }
}

// == 1 deployment: whole deployments in one request
func TestDeploymentWholeInOneRequest(t *testing.T) {
	f := newClassAPI()
	e, out, errb := classEnv(t, f, nil)
	if err := Deployment(e, []string{"start", "ASIX.1", "-y"}); err != nil {
		t.Fatal(err)
	}
	if w := f.writes(); w != "PUT /api/v4/item/deployment/"+clsD1+"/start" {
		t.Errorf("start: one bulk request, got %q", w)
	}
	if !strings.Contains(errb.String(), "Start 2 desktop(s):") || !strings.Contains(errb.String(), "  2 of   3 desktops") {
		t.Errorf("counts only stopped desktops (2 of 3): %q", errb)
	}
	if !strings.Contains(out.String(), "Start requested for 2 desktop(s).") || !strings.Contains(out.String(), "Follow it with: isardvdi students") {
		t.Errorf("out %q", out)
	}

	for _, force := range []bool{false, true} {
		f := newClassAPI()
		e, _, _ := classEnv(t, f, nil)
		args := []string{"stop", "ASIX.1", "-y"}
		if force {
			args = append(args, "--force")
		}
		if err := Deployment(e, args); err != nil {
			t.Fatal(err)
		}
		want := fmt.Sprintf(`PUT /api/v4/item/deployment/%s/stop {"force":%t}`, clsD1, force)
		if w := f.writes(); w != want {
			t.Errorf("stop force=%t: %q, want %q", force, w, want)
		}
	}

	f = newClassAPI()
	e, out, errb = classEnv(t, f, nil)
	if err := Deployment(e, []string{"start", "asix", "-y"}); err != nil {
		t.Fatal(err)
	}
	if w := f.writes(); w != "PUT /api/v4/item/deployment/"+clsD1+"/start" || !strings.Contains(errb.String(), "ASIX2") {
		t.Errorf("a query matching two deployments acts on the ones with work to do: %q / %q", w, errb)
	}
}

func TestDeploymentAsksFirst(t *testing.T) {
	f := newClassAPI()
	e, _, _ := classEnv(t, f, nil)
	var asked []string
	e.Confirm = func(q string) (bool, error) { asked = append(asked, q); return false, nil }
	err := Deployment(e, []string{"start", "ASIX.1"})
	if err == nil || err.Error() != "Cancelled." || len(asked) != 1 || f.writes() != "" {
		t.Errorf("no: cancelled, nothing sent (%v, %v, %q)", err, asked, f.writes())
	}
	e.Confirm = yesConfirm(&asked)
	if err := Deployment(e, []string{"start", "ASIX.1"}); err != nil || f.writes() == "" {
		t.Errorf("yes: sent (%v)", err)
	}
}

// == 2 deployment: groups go desktop by desktop
func TestDeploymentGroups(t *testing.T) {
	f := newClassAPI()
	e, _, errb := classEnv(t, f, nil)
	if err := Deployment(e, []string{"start", "ASIX.1", "--group", "asix1", "-y"}); err != nil {
		t.Fatal(err)
	}
	if w := f.writes(); w != "PUT /api/v4/item/desktop/"+clsS2+"/start" {
		t.Errorf("--group: only the group's stopped desktop: %q", w)
	}
	if !strings.Contains(errb.String(), "groups: 26-27_ASIX1") {
		t.Errorf("--group: plan names the group: %q", errb)
	}

	f = newClassAPI()
	e, _, _ = classEnv(t, f, nil)
	if err := Deployment(e, []string{"stop", "ASIX.1", "--group", "ASIX1", "-y"}); err != nil {
		t.Fatal(err)
	}
	if w := f.writes(); w != "PUT /api/v4/item/desktop/"+clsS1+"/stop" {
		t.Errorf("--group stop: only the started one: %q", w)
	}

	f = newClassAPI()
	e, _, _ = classEnv(t, f, nil)
	if err := Deployment(e, []string{"stop", "ASIX.1", "--group", "ASIX1", "-y", "--force"}); err != nil {
		t.Fatal(err)
	}
	if n := f.count("PUT /api/v4/item/desktop/" + clsS1 + "/stop"); n != 2 {
		t.Errorf("--group --force: the stop sent twice, got %d", n)
	}

	f = newClassAPI()
	e, _, _ = classEnv(t, f, nil)
	err := Deployment(e, []string{"start", "ASIX.1", "--group", "nobody", "-y"})
	if err == nil || !strings.Contains(err.Error(), "docents") || f.writes() != "" {
		t.Errorf("unknown group: refused, lists the groups, no call: %v", err)
	}

	f = newClassAPI()
	e, out, _ := classEnv(t, f, nil) // Confirm fails the test if asked
	if err := Deployment(e, []string{"extend", "ASIX.1"}); err != nil {
		t.Fatal(err)
	}
	if w := f.writes(); w != "PUT /api/v4/item/desktop/"+clsS1+"/extend-timeout" {
		t.Errorf("extend: started desktops only, no confirmation: %q", w)
	}
	if !strings.Contains(out.String(), "Auto-shutdown extended for 1 desktop(s).") || strings.Contains(out.String(), "Follow it") {
		t.Errorf("out %q", out)
	}
}

// == 3 deployment: safety
func TestDeploymentSafety(t *testing.T) {
	f := newClassAPI()
	e, _, _ := classEnv(t, f, nil)
	e.Confirm = func(string) (bool, error) { return false, tty.ErrNoTerminal }
	err := Deployment(e, []string{"stop", "ASIX.1"})
	if err == nil || !strings.Contains(err.Error(), "add -y") || f.writes() != "" {
		t.Errorf("no terminal and no -y: refused, nothing sent: %v", err)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"stop", "nothing-like-this", "-y"}, `No deployment matches "nothing-like-this"`},
		{[]string{"start", "ASIX.1", "--force", "-y"}, "--force only applies to stop"},
		{[]string{"extend", "ASIX.1", "--wait"}, "--wait only applies to start and stop"},
		{[]string{"start", "ASIX.1", "--group"}, "--group needs a name"},
		{[]string{"start", "-y"}, "Usage: isardvdi deployment start"},
		{[]string{"start", "ASIX.1", "--bogus"}, "Unknown flag: --bogus"},
		{[]string{"frobnicate", "ASIX.1"}, "Usage: isardvdi deployment"},
	} {
		err := Deployment(e, c.args)
		if err == nil || !strings.Contains(err.Error(), c.want) || f.writes() != "" {
			t.Errorf("%v: %v (want %q), writes %q", c.args, err, c.want, f.writes())
		}
	}
}

func TestDeploymentFailures(t *testing.T) {
	f := newClassAPI()
	f.hook = func(m, p, b string) (string, bool) {
		if m == "PUT" {
			return `HTTP 403 {"description_code": "desktop_extend_not_allowed"}`, true
		}
		return "", false
	}
	e, out, errb := classEnv(t, f, nil)
	err := Deployment(e, []string{"extend", "ASIX.1"})
	var xe *ExitError
	if !errors.As(err, &xe) || xe.Code != 1 || !strings.Contains(errb.String(), "  Abdellah A: desktop_extend_not_allowed") {
		t.Errorf("all failed: exit 1, the reason per student: %v %q", err, errb)
	}
	if !strings.Contains(out.String(), "extended for 0 desktop(s), 1 failed.") {
		t.Errorf("out %q", out)
	}

	// A bulk request that fails: the deployment's name and the server's answer.
	f = newClassAPI()
	f.set("PUT /api/v4/item/deployment/"+clsD1+"/start", `HTTP 503 down`)
	e, _, errb = classEnv(t, f, nil)
	err = Deployment(e, []string{"start", "ASIX.1", "-y"})
	if !errors.As(err, &xe) || !strings.Contains(errb.String(), "Ubuntu 24 server ASIX.1: HTTP 503") {
		t.Errorf("bulk failure: %v %q", err, errb)
	}

	// Partial: exit 0, the count of failures; with --summary the line schedule reads.
	f = newClassAPI()
	f.set("PUT /api/v4/item/desktop/"+clsS3+"/start", `HTTP 409 {"description_code":"quota_exceeded"}`)
	e, out, errb = classEnv(t, f, nil)
	ok, failed, err := e.deploymentBulk("start", []string{"ASIX.1", "--group", "s", "-y", "--summary"})
	if err != nil || ok != 1 || failed != 1 || !strings.Contains(errb.String(), "Teacher T: quota_exceeded") ||
		!strings.Contains(out.String(), "Start requested for 1 desktop(s), 1 failed.\nSUMMARY ok=1 failed=1\n") {
		t.Errorf("partial: %d %d %v %q %q", ok, failed, err, out, errb)
	}
}

func TestDeploymentNothingToDo(t *testing.T) {
	f := newClassAPI()
	e, out, _ := classEnv(t, f, nil)
	if err := Deployment(e, []string{"start", "ASIX2", "--summary"}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "Nothing to do: no desktop to start in:\n  Ubuntu 26 Server ASIX2") ||
		!strings.HasSuffix(out.String(), "SUMMARY ok=0 failed=0\n") || f.writes() != "" {
		t.Errorf("out %q", out)
	}
}

// == 5c review fixes: matching and waits
func TestDeploymentsMatching(t *testing.T) {
	f := newClassAPI()
	f.set("GET /api/v4/items/deployments", `[{"id":"`+clsD1+`","name":"Ubuntu 24 server ASIX.1"},{"id":"`+clsD2+`","name":"copy of `+clsD1+`"}]`)
	e, _, _ := classEnv(t, f, nil)
	n := func(q ...string) int {
		l, err := e.deploymentsMatching(q)
		if err != nil {
			t.Fatal(err)
		}
		return len(l)
	}
	if n(clsD1) != 1 {
		t.Error("an id picks that deployment only")
	}
	if n("u") != 1 || n("1") != 2 {
		t.Error("a name still picks every deployment containing it")
	}
	f.set("GET /api/v4/items/deployments", `[{"id":"../x","name":"evil"}]`)
	if _, err := e.deploymentsMatching([]string{"evil"}); err == nil || !strings.Contains(err.Error(), "invalid deployment id") {
		t.Errorf("unsafe id: %v", err)
	}
}

func TestDeploymentWait(t *testing.T) {
	// --wait waits only on the desktops whose request went through.
	f := newClassAPI()
	s1 := "Stopped"
	var mu sync.Mutex
	f.hook = func(m, p, b string) (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case m == "PUT" && strings.Contains(p, clsS2):
			return `HTTP 409 {"description_code": "quota_exceeded"}`, true
		case m == "PUT":
			s1 = "Started"
			return "{}", true
		case p == "/api/v4/item/deployment/"+clsD1+"/videowall":
			return `[{"id":"` + clsS1 + `","user_name":"A","group_name":"g1","status":"` + s1 + `"},` +
				`{"id":"` + clsS2 + `","user_name":"B","group_name":"g1","status":"Stopped"}]`, true
		}
		return "", false
	}
	e, out, errb := classEnv(t, f, map[string]string{"ISARDVDI_START_TIMEOUT": "5"})
	if err := Deployment(e, []string{"start", "ASIX.1", "--group", "g1", "--wait", "-y"}); err != nil {
		t.Fatalf("%v %q", err, errb)
	}
	if !strings.Contains(out.String(), "All Started. Failed: 0.") || !strings.Contains(errb.String(), "B: quota_exceeded") {
		t.Errorf("a refused desktop isn't waited for: %q %q", out, errb)
	}

	// A desktop that was already Failed is not taken as done.
	s1 = "Failed"
	f.hook = func(m, p, b string) (string, bool) {
		if p == "/api/v4/item/deployment/"+clsD1+"/videowall" {
			return `[{"id":"` + clsS1 + `","user_name":"A","group_name":"g1","status":"Failed"}]`, true
		}
		return "", false
	}
	e, _, errb = classEnv(t, f, map[string]string{"ISARDVDI_START_TIMEOUT": "1"})
	err := Deployment(e, []string{"start", "ASIX.1", "--group", "g1", "--wait", "-y"})
	if err == nil || !strings.Contains(err.Error(), "1 desktop(s) not Started yet") {
		t.Errorf("already Failed: %v", err)
	}
	if !strings.Contains(errb.String(), "[  0s/1s] 1 desktop(s) not Started yet") {
		t.Errorf("progress %q", errb)
	}

	// A start that ends Failed ends the wait; a temporary error is waited out.
	polls := 0
	f.hook = func(m, p, b string) (string, bool) {
		if p == "/api/v4/item/deployment/"+clsD1+"/videowall" && m == "GET" {
			polls++
			switch {
			case polls <= 1: // the plan
				return `[{"id":"` + clsS1 + `","user_name":"A","group_name":"g1","status":"Stopped"}]`, true
			case polls == 2:
				return `HTTP 502 bad gateway`, true
			}
			return `[{"id":"` + clsS1 + `","user_name":"A","group_name":"g1","status":"Failed"}]`, true
		}
		return "", false
	}
	e, out, _ = classEnv(t, f, nil)
	if err := Deployment(e, []string{"start", "ASIX.1", "--group", "g1", "--wait", "-y"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "All Started. Failed: 1.") || polls != 3 {
		t.Errorf("%q, %d polls", out, polls)
	}

	// Any other error ends the wait at once.
	polls = 0
	f.hook = func(m, p, b string) (string, bool) {
		if p == "/api/v4/item/deployment/"+clsD1+"/videowall" && m == "GET" {
			polls++
			if polls > 1 {
				return `HTTP 403 nope`, true
			}
			return `[{"id":"` + clsS1 + `","user_name":"A","group_name":"g1","status":"Stopped"}]`, true
		}
		return "", false
	}
	e, _, _ = classEnv(t, f, nil)
	if err := Deployment(e, []string{"start", "ASIX.1", "--group", "g1", "--wait", "-y"}); err == nil || polls != 2 {
		t.Errorf("403 while waiting: %v, %d polls", err, polls)
	}
}

func TestDeploymentsAndStudentsTables(t *testing.T) {
	f := newClassAPI()
	e, out, _ := classEnv(t, f, nil)
	for _, alias := range []string{"deployments", "deps", "deployment", "dep"} {
		out.Reset()
		if err := Registry[alias](e, nil); err != nil {
			t.Fatal(err)
		}
		l := strings.Split(out.String(), "\n")
		if strings.Join(strings.Fields(l[0]), " ") != "NAME USERS DESKTOPS STARTED ROLE ID" ||
			strings.Join(strings.Fields(l[1]), " ") != "Ubuntu 24 server ASIX.1 3 3 1 owner "+clsD1 ||
			!strings.Contains(l[2], "co-owner") {
			t.Errorf("%s:\n%s", alias, out)
		}
	}

	f.set("GET /api/v4/item/deployment/"+clsD1+"/videowall", `{"desktops":[
		{"id":"`+clsS2+`","user_name":"bob","group_name":"g","status":"Stopped","ip":null},
		{"id":"`+clsS1+`","user_name":"Ana\u001b[2J","group_name":"g","status":"Started","ip":"10.2.0.1"},
		{"id":"`+clsS3+`","user_name":null,"group_name":"g","status":"Stopped"}]}`)
	out.Reset()
	if err := Students(e, []string{"asix.1"}); err != nil {
		t.Fatal(err)
	}
	l := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(l) != 4 || !strings.HasPrefix(l[0], "STUDENT") || !strings.HasPrefix(l[1], "null") ||
		!strings.HasPrefix(l[2], "Ana?[2J") || !strings.Contains(l[2], "10.2.0.1") || !strings.HasPrefix(l[3], "bob") ||
		!strings.Contains(l[3], " - ") || strings.Contains(out.String(), "\x1b") {
		t.Errorf("sorted by student, cleaned, '-' for no IP:\n%s", out)
	}
	if err := Students(e, nil); err == nil || !strings.Contains(err.Error(), "Usage: isardvdi students") {
		t.Errorf("no args: %v", err)
	}
}
