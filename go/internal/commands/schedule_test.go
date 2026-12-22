package commands

// Tests for 'schedule' (tests/test_schedule.sh, test_revoked.sh section 3). systemd, Task
// Scheduler, notify-send and PowerShell are fakes; the portal is classAPI. Schedule names are
// "t-..." on purpose: never the names of the real class timers.

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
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
	"unicode/utf16"

	"github.com/jvidal86/isardvdi-cli/internal/api"
	"github.com/jvidal86/isardvdi-cli/internal/jsonx"
)

const (
	schD1 = "d1111111-1111-1111-1111-111111111111"
	schD2 = "d2222222-2222-2222-2222-222222222222"
	schS1 = "51111111-1111-1111-1111-111111111111"
	schS2 = "52222222-2222-2222-2222-222222222222"
)

var schCET = time.FixedZone("CET", 3600)

// schedWorld plays systemctl, schtasks, notify-send and PowerShell.
type schedWorld struct {
	t         *testing.T
	mu        sync.Mutex
	sysctl    []string // systemctl calls, after --user
	schtasks  []string
	tasks     map[string]string // task name -> XML given to /Create (decoded)
	notify    []string          // "title|body|urgency"
	toasts    []*exec.Cmd
	next      string // what 'systemctl show' prints
	failOn    string // the systemctl/schtasks verb that fails
	noSession bool   // systemctl --user show-environment fails
	noTask    bool   // schtasks /Query fails
	missing   map[string]bool
}

func (w *schedWorld) exec(c *exec.Cmd) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	args := c.Args[1:]
	switch filepath.Base(c.Path) {
	case "systemctl":
		if len(args) == 0 || args[0] != "--user" {
			w.t.Errorf("systemctl without --user: %v", args)
			return errors.New("no")
		}
		args = args[1:]
		w.sysctl = append(w.sysctl, strings.Join(args, " "))
		switch {
		case args[0] == "show-environment" && w.noSession:
			return errors.New("exit 1")
		case args[0] == w.failOn:
			if c.Stderr != nil {
				fmt.Fprintln(c.Stderr, "Failed to enable unit")
			}
			return errors.New("exit 1")
		case args[0] == "show" && c.Stdout != nil:
			fmt.Fprintln(c.Stdout, w.next)
		}
		return nil
	case "schtasks.exe":
		w.schtasks = append(w.schtasks, strings.Join(args, " "))
		if args[0] == w.failOn {
			if c.Stderr != nil {
				fmt.Fprintln(c.Stderr, "ERROR: The task XML is malformed.")
			}
			return errors.New("exit 1")
		}
		if args[0] == "/Query" && w.noTask {
			return errors.New("exit 1")
		}
		if args[0] == "/Create" {
			b, err := os.ReadFile(args[2]) // read now: it is removed afterwards
			if err != nil {
				w.t.Errorf("task XML: %v", err)
				return err
			}
			if len(b) < 2 || b[0] != 0xFF || b[1] != 0xFE || len(b)%2 != 0 {
				w.t.Errorf("task XML is not UTF-16LE with a BOM")
			}
			u := make([]uint16, (len(b)-2)/2)
			for i := range u {
				u[i] = binary.LittleEndian.Uint16(b[2+2*i:])
			}
			w.tasks[args[4]] = string(utf16.Decode(u))
		}
		return nil
	case "notify-send":
		// -u URGENCY -a isardvdi TITLE BODY
		w.notify = append(w.notify, args[4]+"|"+args[5]+"|"+args[1])
		return nil
	case "powershell.exe":
		w.toasts = append(w.toasts, c)
		return nil
	}
	w.t.Errorf("unexpected program: %v", c.Args)
	return errors.New("unexpected")
}

func (w *schedWorld) calls() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return strings.Join(w.sysctl, "\n")
}

func (w *schedWorld) reset() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.sysctl, w.schtasks, w.notify, w.toasts = nil, nil, nil, nil
}

func schedAPI() *classAPI {
	f := newClassAPI()
	f.routes["GET /api/v4/items/deployments"] = `{"deployments":[{"id":"` + schD1 + `","name":"win server 25 Unique SID","total_desktops":10},` +
		`{"id":"` + schD2 + `","name":"Windows 11 uniquie SID ASIX2","total_desktops":10}]}`
	schedDesktops(f, "Stopped")
	f.routes["GET /api/v4/item/deployment/"+schD2+"/videowall"] = `{"desktops":[]}`
	return f
}

func schedDesktops(f *classAPI, state string) {
	f.set("GET /api/v4/item/deployment/"+schD1+"/videowall", `{"desktops":[`+
		`{"id":"`+schS1+`","user_name":"Pol A","group_name":"26-27_ASIX2","status":"`+state+`"},`+
		`{"id":"`+schS2+`","user_name":"Teacher","group_name":"docents","status":"`+state+`"}]}`)
}

type schedT struct {
	e         *Env
	w         *schedWorld
	f         *classAPI
	out, errb *bytes.Buffer
	now       *time.Time
	units     string
}

// schedEnv: an Env whose HOME, XDG_CONFIG_HOME and settings folder are temporary, whose every
// program is a fake, and which has an API key.
func schedEnv(t *testing.T, goos string, vars map[string]string) *schedT {
	t.Helper()
	oldSID := userSID // the fake tasks name the user from USERDOMAIN/USERNAME, even on Windows
	userSID = func() string { return "" }
	t.Cleanup(func() { userSID = oldSID })
	f := schedAPI()
	cl := schedHTTP(t, f)
	home := t.TempDir()
	env := map[string]string{"HOME": home, "USERPROFILE": home, "XDG_CONFIG_HOME": filepath.Join(home, "xdg"), "DISPLAY": ":0"}
	for k, v := range vars {
		env[k] = v
	}
	w := &schedWorld{t: t, next: "Tue 2026-11-03 14:58:00 CET", tasks: map[string]string{}, missing: map[string]bool{}}
	now := time.Date(2026, 11, 3, 14, 58, 0, 0, schCET) // a Tuesday
	st := &schedT{w: w, f: f, now: &now, units: filepath.Join(home, "xdg", "systemd", "user")}
	var mu sync.Mutex
	var out, errb bytes.Buffer
	st.out, st.errb = &out, &errb
	st.e = &Env{Out: &out, Err: &errb, Dir: filepath.Join(home, "config"), HTTP: cl, GOOS: goos,
		Getenv: func(k string) string { return env[k] },
		Now:    func() time.Time { mu.Lock(); defer mu.Unlock(); return *st.now },
		Sleep:  func(d time.Duration) { mu.Lock(); *st.now = st.now.Add(d); mu.Unlock() },
		Exec:   w.exec,
		LookPath: func(name string) (string, error) {
			if w.missing[name] {
				return "", errors.New("not found")
			}
			return "/fake/bin/" + name, nil
		},
		Confirm: func(q string) (bool, error) {
			t.Errorf("unexpected question: %s", q)
			return false, errors.New("no")
		},
	}
	os.MkdirAll(st.e.Dir, 0o700)
	os.WriteFile(filepath.Join(st.e.Dir, "apikey"), []byte("fake-key"), 0o600)
	old := selfPath
	selfPath = func() (string, error) { return "/opt/isardvdi/bin/isardvdi", nil }
	t.Cleanup(func() { selfPath = old })
	return st
}

// schedHTTP: an API client on the fake portal f.
func schedHTTP(t *testing.T, f *classAPI) *api.Client {
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	cl := api.New(srv.URL, staticCreds{})
	cl.HTTP = srv.Client()
	return cl
}

// run runs 'schedule ARGS' and returns its error; out/err and the fakes' records start empty.
func (s *schedT) run(args ...string) error {
	s.out.Reset()
	s.errb.Reset()
	s.w.reset()
	s.f.mu.Lock()
	s.f.calls = nil
	s.f.mu.Unlock()
	return Schedule(s.e, args)
}

func (s *schedT) file() []*jsonx.Object {
	s.e.cfg = nil
	all, err := s.e.schedLoad()
	if err != nil {
		s.w.t.Fatal(err)
	}
	return all
}

func (s *schedT) unit(name string) string {
	b, _ := os.ReadFile(filepath.Join(s.units, name))
	return string(b)
}

func (s *schedT) lastLog() string {
	b, _ := os.ReadFile(s.e.schedLogFile())
	l := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	return l[len(l)-1]
}

func fexists(p string) bool { _, err := os.Stat(p); return err == nil }

// == 1 times
func TestSchedTimes(t *testing.T) {
	if got := dayNorm("TUE") + " " + dayNorm("dj") + " " + dayNorm("divendres"); got != "Tue Thu Fri" {
		t.Errorf("day names: %q", got)
	}
	if s, err := parseSlot("tue,dj 9:05"); err != nil || strings.Join(s, ",") != "Tue 09:05,Thu 09:05" {
		t.Errorf("two days: %v %v", s, err)
	}
	for _, bad := range []string{"tue", "tue 25:00", "tue 15:60", "xyz 15:00", "tue 15:00 extra", "15:00 tue", "", ", 15:00"} {
		if _, err := parseSlot(bad); err == nil {
			t.Errorf("accepted --at %q", bad)
		}
	}
	for in, want := range map[[2]any]string{{"Tue 15:00", 2}: "Tue 14:58", {"Mon 00:01", 2}: "Sun 23:59", {"Fri 18:30", 0}: "Fri 18:30", {"Wed 10:00", 120}: "Wed 08:00"} {
		if got := slotMinus(in[0].(string), in[1].(int)); got != want {
			t.Errorf("slotMinus%v = %q, want %q", in, got, want)
		}
	}
	if got := sortSlots([]string{"Thu 16:00", "Mon 15:00", "Tue 15:00", "Mon 09:00", "Tue 15:00"}); strings.Join(got, ",") != "Mon 09:00,Mon 15:00,Tue 15:00,Thu 16:00" {
		t.Errorf("slots sorted by week: %v", got)
	}
}

// == 2 add
func TestSchedAdd(t *testing.T) {
	s := schedEnv(t, "linux", nil)
	if err := s.run("add", "t-aso", "--at", "tue 15:00", "--at", "thu 16:00", "--deployment", "win server", "--deployment", "Windows 11", "--group", "asix2"); err != nil {
		t.Fatalf("%v\n%s", err, s.errb)
	}
	all := s.file()
	if len(all) != 1 || sName(all[0]) != "t-aso" || sBefore(all[0]) != 2 || len(sDeps(all[0])) != 2 || strings.Join(sStrings(all[0], "groups"), ",") != "asix2" {
		t.Errorf("saved: %v", all)
	}
	if fi, _ := os.Stat(s.e.schedFile()); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("the file is not private: %v", fi.Mode())
	}
	// Same file as bash writes (jq .): key order, two-space indent, deployments sorted by id.
	b, _ := os.ReadFile(s.e.schedFile())
	want := `[
  {
    "name": "t-aso",
    "slots": [
      "Tue 15:00",
      "Thu 16:00"
    ],
    "before": 2,
    "deployments": [
      {
        "id": "` + schD1 + `",
        "name": "win server 25 Unique SID"
      },
      {
        "id": "` + schD2 + `",
        "name": "Windows 11 uniquie SID ASIX2"
      }
    ],
    "groups": [
      "asix2"
    ],
    "enabled": true
  }
]
`
	if string(b) != want {
		t.Errorf("schedules.json:\n%s\nwant:\n%s", b, want)
	}
	// The units, exactly as bash writes them.
	if got, want := s.unit("isardvdi-schedule-t-aso.timer"), `[Unit]
Description=IsardVDI: start the desktops of schedule t-aso before class

[Timer]
OnCalendar=Tue *-*-* 14:58:00
OnCalendar=Thu *-*-* 15:58:00
AccuracySec=1s

[Install]
WantedBy=timers.target
`; got != want {
		t.Errorf("timer:\n%s\nwant:\n%s", got, want)
	}
	if got, want := s.unit("isardvdi-schedule-t-aso.service"), `[Unit]
Description=IsardVDI: start the desktops of schedule t-aso

[Service]
Type=oneshot
ExecStart=/opt/isardvdi/bin/isardvdi schedule run t-aso --from-timer
TimeoutStartSec=15min
`; got != want {
		t.Errorf("service:\n%s\nwant:\n%s", got, want)
	}
	if strings.Contains(s.unit("isardvdi-schedule-t-aso.timer"), "Persistent") {
		t.Error("no catch-up run after the computer was off")
	}
	if c := s.w.calls(); !strings.Contains(c, "daemon-reload\nenable isardvdi-schedule-t-aso.timer\nrestart isardvdi-schedule-t-aso.timer") {
		t.Errorf("timer enabled and started:\n%s", c)
	}
	o := s.out.String()
	for _, want := range []string{"t-aso\n", "  class:   Tue 15:00, Thu 16:00  →  desktops start 2 min before", "  starts:  Windows 11 uniquie SID ASIX2  (10 desktops)",
		"  groups:  asix2 only", "  next:    Tue 2026-11-03 14:58:00 CET"} {
		if !strings.Contains(o, want) {
			t.Errorf("list lacks %q:\n%s", want, o)
		}
	}

	before, _ := os.ReadFile(s.e.schedFile())
	for _, tc := range []struct {
		what string
		args []string
	}{
		{"duplicate name", []string{"add", "t-aso", "--at", "mon 15:00", "--deployment", "win server"}},
		{"bad name", []string{"add", "Bad Name", "--at", "mon 15:00", "--deployment", "win server"}},
		{"no deployment", []string{"add", "t-bd", "--at", "mon 15:00"}},
		{"no --at", []string{"add", "t-bd", "--deployment", "win server"}},
		{"unknown deployment", []string{"add", "t-bd", "--at", "mon 15:00", "--deployment", "nothing like it"}},
		{"--rename on add", []string{"add", "t-bd", "--at", "mon 15:00", "--deployment", "win server", "--rename", "x"}},
		{"bad --before", []string{"add", "t-bd", "--at", "mon 15:00", "--deployment", "win server", "--before", "121"}},
		{"unknown option", []string{"add", "t-bd", "--at", "mon 15:00", "--deployment", "win server", "--wat"}},
		{"no name", []string{"add", "--at", "mon 15:00"}},
	} {
		if err := s.run(tc.args...); err == nil {
			t.Errorf("%s: accepted", tc.what)
		}
		if after, _ := os.ReadFile(s.e.schedFile()); !bytes.Equal(before, after) {
			t.Errorf("%s: the file changed", tc.what)
		}
	}
	if err := s.run("add", "t-bd", "--at", "mon 15:00", "--at", "fri 18:30", "--deployment", "Windows 11", "--before", "5"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.unit("isardvdi-schedule-t-bd.timer"), "\nOnCalendar=Fri *-*-* 18:25:00\n") {
		t.Errorf("5 min before:\n%s", s.unit("isardvdi-schedule-t-bd.timer"))
	}
}

func schedTwo(t *testing.T, goos string) *schedT {
	s := schedEnv(t, goos, nil)
	if err := s.run("add", "t-aso", "--at", "tue 15:00", "--at", "thu 16:00", "--deployment", "win server", "--deployment", "Windows 11", "--group", "asix2"); err != nil {
		t.Fatal(err)
	}
	if err := s.run("add", "t-bd", "--at", "mon 15:00", "--at", "fri 18:30", "--deployment", "Windows 11", "--before", "5"); err != nil {
		t.Fatal(err)
	}
	return s
}

// == 3 edit, enable/disable, remove
func TestSchedEditEnableRemove(t *testing.T) {
	s := schedTwo(t, "linux")
	if err := s.run("edit", "t-bd", "--at", "wed 10:00"); err != nil {
		t.Fatal(err)
	}
	tm := s.unit("isardvdi-schedule-t-bd.timer")
	if all := s.file(); strings.Join(sStrings(all[1], "slots"), ",") != "Wed 10:00" || !strings.Contains(tm, "OnCalendar=Wed *-*-* 09:55:00") || strings.Contains(tm, "Fri") {
		t.Errorf("--at replaces the slots:\n%s", tm)
	}
	if err := s.run("edit", "t-aso", "--no-group"); err != nil || len(sStrings(s.file()[0], "groups")) != 0 {
		t.Errorf("--no-group clears groups: %v", err)
	}
	if s.file()[0].Get("groups") == nil {
		t.Error("groups must stay an empty list, as bash writes it")
	}
	if err := s.run("edit", "t-bd", "--rename", "t-gbd"); err != nil {
		t.Fatal(err)
	}
	if !fexists(filepath.Join(s.units, "isardvdi-schedule-t-gbd.timer")) || fexists(filepath.Join(s.units, "isardvdi-schedule-t-bd.timer")) || sName(s.file()[1]) != "t-gbd" {
		t.Error("--rename moves the timer")
	}
	if !strings.Contains(s.w.calls(), "disable --now isardvdi-schedule-t-bd.timer") {
		t.Errorf("the old timer is stopped:\n%s", s.w.calls())
	}
	if err := s.run("edit", "t-gbd", "--rename", "t-aso"); err == nil {
		t.Error("rename onto an existing one accepted")
	}
	if err := s.run("edit", "t-gbd"); err == nil {
		t.Error("edit with nothing to change accepted")
	}
	if err := s.run("edit", "t-none", "--before", "3"); err == nil {
		t.Error("edit of a missing schedule accepted")
	}
	if err := s.run("disable", "t-gbd"); err != nil || !strings.Contains(s.w.calls(), "disable --now isardvdi-schedule-t-gbd.timer") || sEnabled(s.file()[1]) || s.file()[1].Get("enabled") != false {
		t.Errorf("disable: timer stopped, kept in the file: %v\n%s", err, s.w.calls())
	}
	if !strings.Contains(s.out.String(), `Schedule "t-gbd" is off (holidays?): isardvdi schedule enable t-gbd`) {
		t.Errorf("%s", s.out)
	}
	if err := s.run("list"); err != nil {
		t.Fatal(err)
	}
	if o := s.out.String(); !strings.Contains(o, "t-gbd   (OFF)\n") || !regexp.MustCompile(`t-gbd   \(OFF\)\n(  .*\n)*  next:    -\n`).MatchString(o) {
		t.Errorf("list marks it OFF, without a next run:\n%s", o)
	}
	if err := s.run("enable", "t-gbd"); err != nil || !strings.Contains(s.w.calls(), "restart isardvdi-schedule-t-gbd.timer") {
		t.Errorf("enable: timer back: %v", err)
	}
	if err := s.run("remove", "t-gbd"); err != nil {
		t.Fatal(err)
	}
	if fexists(filepath.Join(s.units, "isardvdi-schedule-t-gbd.timer")) || fexists(filepath.Join(s.units, "isardvdi-schedule-t-gbd.service")) || len(s.file()) != 1 {
		t.Error("remove: units and entry gone")
	}
	if !strings.Contains(s.out.String(), `Removed schedule "t-gbd" (its desktops are not touched).`) {
		t.Errorf("%s", s.out)
	}
	if err := s.run("remove", "t-gbd"); err == nil {
		t.Error("removing it again accepted")
	}
	for _, a := range [][]string{{"remove"}, {"remove", "a", "b"}, {"enable"}, {"disable", "t-none"}, {"bogus"}} {
		if err := s.run(a...); err == nil {
			t.Errorf("%v accepted", a)
		}
	}
}

// remove works without a systemd session (bash doesn't check it there).
func TestSchedRemoveWithoutSession(t *testing.T) {
	s := schedTwo(t, "linux")
	s.w.noSession = true
	if err := s.run("remove", "t-bd"); err != nil || len(s.file()) != 1 {
		t.Errorf("remove: %v", err)
	}
}

func TestSchedListEmptyAndNoServer(t *testing.T) {
	s := schedEnv(t, "linux", nil)
	if err := s.run(); err != nil || !strings.Contains(s.out.String(), "No schedules. Add one") {
		t.Errorf("%v %s", err, s.out)
	}
	if err := s.run("add", "t-aso", "--at", "tue 15:00", "--deployment", schD2); err != nil {
		t.Fatal(err)
	}
	s.f.set("GET /api/v4/items/deployments", "HTTP 500 boom")
	if err := s.run("list"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.out.String(), "  starts:  Windows 11 uniquie SID ASIX2  (not found on the server)") || s.errb.Len() != 0 {
		t.Errorf("server down: the saved names, quietly:\n%s\nerr: %s", s.out, s.errb)
	}
}

// == 4 run (what the timer does)
func TestSchedRun(t *testing.T) {
	s := schedTwo(t, "linux")
	s.run("edit", "t-aso", "--no-group")
	if err := s.run("run", "t-aso"); err != nil {
		t.Fatal(err)
	}
	if w := s.f.writes(); w != "PUT /api/v4/item/deployment/"+schD1+"/start" {
		t.Errorf("starts the stopped desktops of its deployments: %q", w)
	}
	if l := s.lastLog(); !strings.HasPrefix(l, "Tue 2026-11-03 14:58 [t-aso] ok: Start requested for 2") {
		t.Errorf("logged as ok: %q", l)
	}
	if len(s.w.notify) != 1 || !strings.HasSuffix(s.w.notify[0], "|normal") {
		t.Errorf("notified: %v", s.w.notify)
	}

	schedDesktops(s.f, "Started")
	if err := s.run("run", "t-aso"); err != nil || s.f.writes() != "" {
		t.Errorf("idempotent: all running, no start sent: %v %q", err, s.f.writes())
	}
	if !strings.Contains(s.lastLog(), "ok: nothing to do: all already running") {
		t.Errorf("logged as nothing to do: %q", s.lastLog())
	}

	schedDesktops(s.f, "Stopped")
	s.run("edit", "t-aso", "--group", "asix2")
	if err := s.run("run", "t-aso"); err != nil || s.f.writes() != "PUT /api/v4/item/desktop/"+schS1+"/start" {
		t.Errorf("with a group: only that group's desktops: %v %q", err, s.f.writes())
	}

	s.run("disable", "t-aso")
	if err := s.run("run", "t-aso"); err != nil || s.f.writes() != "" || !strings.Contains(s.lastLog(), "[t-aso] skipped: the schedule is off") {
		t.Errorf("disabled: nothing sent, logged as skipped: %v %q", err, s.lastLog())
	}
	s.run("enable", "t-aso")

	os.Remove(filepath.Join(s.e.Dir, "apikey"))
	s.e.store = nil
	if err := s.run("run", "t-aso"); err == nil || !strings.Contains(err.Error(), "API key") || len(s.f.calls) != 0 {
		t.Errorf("no API key: refused (never a Microsoft sign-in): %v %v", err, s.f.calls)
	}
	s.w.notify = nil
	if err := s.run("run", "t-aso", "--from-timer"); err == nil || !strings.Contains(s.lastLog(), "[t-aso] FAILED: no API key") ||
		len(s.w.notify) != 1 || !strings.HasSuffix(s.w.notify[0], "|critical") {
		t.Errorf("no API key from the timer: logged and notified (Windows keeps no output): %v %q %q", err, s.lastLog(), s.w.notify)
	}
	os.WriteFile(filepath.Join(s.e.Dir, "apikey"), []byte("fake-key"), 0o600)
	s.e.store = nil

	s.f.hook = func(m, p, b string) (string, bool) {
		if m == "PUT" {
			return "HTTP 500 boom", true
		}
		return "", false
	}
	err := s.run("run", "t-aso")
	var xe *ExitError
	if !errors.As(err, &xe) || xe.Code != 1 || !strings.Contains(s.lastLog(), "FAILED") {
		t.Errorf("server error: exit 1, logged FAILED: %v %q", err, s.lastLog())
	}
	b, _ := os.ReadFile(s.e.schedLogFile())
	if n := strings.Count(string(b), "\n"); n < 5 {
		t.Errorf("the log keeps a few lines: %d", n)
	}
	if fi, _ := os.Stat(s.e.schedLogFile()); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("the log is not private: %v", fi.Mode())
	}
	if err := s.run("run"); err == nil {
		t.Error("run without a name")
	}
	if err := s.run("run", "t-aso", "--now"); err == nil {
		t.Error("unknown flag")
	}
	if err := s.run("run", "t-none"); err == nil {
		t.Error("missing schedule")
	}
}

// == 5 robustness (review findings)
func TestSchedRunRobustness(t *testing.T) {
	s := schedTwo(t, "linux")
	s.run("edit", "t-aso", "--no-group")
	os.Remove(s.e.schedLogFile())
	ntfy := schedNtfy(t, s.e)
	if err := s.run("run", "t-aso"); err != nil || !fexists(s.e.schedLogFile()) || len(s.w.notify) != 1 || !strings.HasSuffix(s.w.notify[0], "|normal") {
		t.Errorf("first run ever: exit 0, logged, notified: %v %v", err, s.w.notify)
	}
	if ntfy.count() != 0 {
		t.Error("a run that worked: no push")
	}

	*s.now = time.Date(2026, 11, 3, 16, 30, 0, 0, schCET)
	if err := s.run("run", "t-aso", "--from-timer"); err != nil || len(s.f.calls) != 0 || !strings.Contains(s.lastLog(), "skipped: 92 min after start time") {
		t.Errorf("from the timer 92 min late: skipped, nothing sent: %v %q", err, s.lastLog())
	}
	*s.now = time.Date(2026, 11, 3, 14, 58, 0, 0, schCET)
	if err := s.run("run", "t-aso", "--from-timer"); err != nil || !strings.Contains(s.f.writes(), "/start") {
		t.Errorf("from the timer on time: starts: %v", err)
	}
	*s.now = time.Date(2026, 11, 3, 16, 30, 0, 0, schCET)
	if err := s.run("run", "t-aso"); err != nil || !strings.Contains(s.f.writes(), "/start") {
		t.Errorf("by hand, late or not: starts: %v", err)
	}

	// The network comes up only on the third try.
	tries := 0
	s.f.hook = func(m, p, b string) (string, bool) {
		if p == "/api/v4/items/deployments" {
			tries++
			if tries < 3 {
				return "HTTP 503 down", true
			}
		}
		return "", false
	}
	*s.now = time.Date(2026, 11, 3, 14, 58, 0, 0, schCET)
	if err := s.run("run", "t-aso", "--from-timer"); err != nil || tries < 3 || !strings.Contains(s.lastLog(), "] ok:") {
		t.Errorf("from the timer: down twice, retried, then ok: %v tries=%d %q", err, tries, s.lastLog())
	}
	if d := s.now.Sub(time.Date(2026, 11, 3, 14, 58, 0, 0, schCET)); d != time.Minute {
		t.Errorf("30 s between tries: waited %v", d)
	}

	// No connection at all: a real "no answer" from the client.
	tries = 0
	closed := httptest.NewTLSServer(http.NotFoundHandler())
	closed.Close()
	down := api.New(closed.URL, staticCreds{})
	s.e.HTTP, s.e.client = down, nil
	t0 := *s.now
	err := s.run("run", "t-aso")
	if err == nil || !s.now.Equal(t0) {
		t.Errorf("by hand: no retry, fails at once: %v, waited %v", err, s.now.Sub(t0))
	}
	if !strings.Contains(s.lastLog(), "FAILED: HTTP 000") {
		t.Errorf("network down: logged FAILED with the cause: %q", s.lastLog())
	}
	if p := ntfy.last(); p != "IsardVDI: t-aso|FAILED to start the desktops. No connection to the portal.|high" {
		t.Errorf("pushed to the phone, with the cause: %q", p)
	}
	s.e.HTTP = schedHTTP(t, s.f)

	// A deployment deleted on the server: the other still starts.
	s.f.hook = nil
	s.f.set("GET /api/v4/items/deployments", `{"deployments":[{"id":"`+schD1+`","name":"win server 25 Unique SID","total_desktops":10}]}`)
	if err := s.run("run", "t-aso"); err != nil || !strings.Contains(s.f.writes(), schD1+"/start") {
		t.Errorf("a deployment deleted: the other still starts: %v %q", err, s.f.writes())
	}
	if l := s.lastLog(); !regexp.MustCompile(`PARTIAL: .*Windows 11 uniquie SID ASIX2`).MatchString(l) || len(s.w.notify) != 1 || !strings.HasSuffix(s.w.notify[0], "|critical") {
		t.Errorf("logged PARTIAL with its name, critical: %q %v", l, s.w.notify)
	}
	if p := ntfy.last(); p != "IsardVDI: t-aso|Some desktops did not start. See: isardvdi schedule list|high" {
		t.Errorf("pushed, without the deployment's name: %q", p)
	}

	// Server text never reaches the notification or the push.
	s.f.set("GET /api/v4/items/deployments", schedAPI().routes["GET /api/v4/items/deployments"])
	s.f.hook = func(m, p, b string) (string, bool) {
		if m == "PUT" {
			return `HTTP 500 <a href="https://evil.example">Sign in again</a>`, true
		}
		return "", false
	}
	if err := s.run("run", "t-aso"); err == nil || strings.Contains(strings.Join(s.w.notify, "\n"), "evil") || !strings.Contains(strings.Join(s.w.notify, "\n"), "FAILED to start") {
		t.Errorf("server text in the notification: %v %v", err, s.w.notify)
	}
	if strings.Contains(ntfy.all(), "evil") {
		t.Error("server text reached the push")
	}

	// One desktop refused, one started: PARTIAL from the counts, no SUMMARY line shown.
	s.run("edit", "t-aso", "--group", "asix2")
	s.f.set("GET /api/v4/item/deployment/"+schD1+"/videowall", `{"desktops":[`+
		`{"id":"`+schS1+`","user_name":"Pol A","group_name":"26-27_ASIX2","status":"Stopped"},`+
		`{"id":"`+schS2+`","user_name":"Pau B","group_name":"26-27_ASIX2","status":"Stopped"}]}`)
	s.f.hook = func(m, p, b string) (string, bool) {
		if m == "PUT" && strings.Contains(p, schS2) {
			return `HTTP 409 {"description_code": "quota_exceeded"}`, true
		}
		return "", false
	}
	if err := s.run("run", "t-aso"); err != nil || !strings.Contains(s.lastLog(), "PARTIAL: Start requested for 1 desktop(s), 1 failed") || !strings.HasSuffix(s.w.notify[0], "|critical") {
		t.Errorf("one of two refused: PARTIAL, critical: %v %q %v", err, s.lastLog(), s.w.notify)
	}
	if strings.Contains(s.out.String(), "SUMMARY") {
		t.Error("the SUMMARY line is shown")
	}

	// A deployment whose name contains a stored id is not started by that id.
	s.f.hook = nil
	s.f.set("GET /api/v4/items/deployments", `{"deployments":[{"id":"`+schD1+`","name":"w"},{"id":"`+schD2+`","name":"Windows 11 uniquie SID ASIX2"},{"id":"d3333333-3333-3333-3333-333333333333","name":"copy of `+schD1+`"}]}`)
	s.run("edit", "t-aso", "--no-group")
	s.run("run", "t-aso")
	if strings.Contains(s.f.writes(), "d3333333") || strings.Contains(strings.Join(s.f.calls, " "), "d3333333") {
		t.Error("an id matched another deployment's name")
	}

	// None of its deployments left.
	s.f.set("GET /api/v4/items/deployments", `{"deployments":[]}`)
	if err := s.run("run", "t-aso"); err == nil || !strings.Contains(s.lastLog(), "FAILED: None of its deployments exists on the server any more.") {
		t.Errorf("no deployment left: %v %q", err, s.lastLog())
	}
}

// A saved deployment id that isn't a UUID never reaches the bulk start (it would read as a flag).
func TestSchedRunRefusesABadStoredID(t *testing.T) {
	s := schedEnv(t, "linux", nil)
	os.WriteFile(s.e.schedFile(), []byte(`[{"name":"t-x","slots":["Tue 15:00"],"before":2,"deployments":[{"id":"--force","name":"x"}],"groups":[],"enabled":true}]`), 0o600)
	s.f.set("GET /api/v4/items/deployments", `{"deployments":[{"id":"--force","name":"x"}]}`)
	if err := s.run("run", "t-x"); err == nil || s.f.writes() != "" {
		t.Errorf("%v %q", err, s.f.writes())
	}
}

// systemd refuses: the file is left as it was, and no unit stays behind.
func TestSchedSystemdRefuses(t *testing.T) {
	s := schedTwo(t, "linux")
	before, _ := os.ReadFile(s.e.schedFile())
	s.w.failOn = "enable"
	err := s.run("add", "t-bd2", "--at", "mon 15:00", "--deployment", "Windows 11")
	after, _ := os.ReadFile(s.e.schedFile())
	if err == nil || !bytes.Equal(before, after) || fexists(filepath.Join(s.units, "isardvdi-schedule-t-bd2.timer")) || !strings.Contains(s.errb.String(), "Failed to enable") {
		t.Errorf("refused, file unchanged, no unit left: %v\n%s", err, s.errb)
	}
	if err == nil || !strings.Contains(err.Error(), "systemd refused the timer") {
		t.Errorf("%v", err)
	}
	// The very first schedule refused: no file left either.
	s2 := schedEnv(t, "linux", nil)
	s2.w.failOn = "restart"
	if err := s2.run("add", "t-aso", "--at", "mon 15:00", "--deployment", "Windows 11"); err == nil || fexists(s2.e.schedFile()) {
		t.Errorf("first schedule refused: %v", err)
	}
	// A refused rename: the file as it was, the old timer back, no new one.
	s.w.failOn = "enable"
	err = s.run("edit", "t-bd", "--rename", "t-x")
	after, _ = os.ReadFile(s.e.schedFile())
	if err == nil || !bytes.Equal(before, after) || fexists(filepath.Join(s.units, "isardvdi-schedule-t-x.timer")) ||
		!strings.Contains(s.unit("isardvdi-schedule-t-bd.timer"), "OnCalendar=Fri *-*-* 18:25:00") {
		t.Errorf("refused rename: %v", err)
	}
	s.w.failOn = ""
	s.w.noSession = true
	if err := s.run("add", "t-bd2", "--at", "mon 15:00", "--deployment", "Windows 11"); err == nil || !strings.Contains(err.Error(), "systemd user session") {
		t.Errorf("no systemd user session: refused before saving: %v", err)
	}
	if after, _ := os.ReadFile(s.e.schedFile()); !bytes.Equal(before, after) || strings.Contains(s.w.calls(), "daemon-reload") {
		t.Error("no session: something changed")
	}
}

// == 5b list --json (for the tray)
func TestSchedListJSON(t *testing.T) {
	s := schedTwo(t, "linux")
	s.run("disable", "t-bd")
	s.e.schedLog("t-aso", "ok: Start requested for 2 desktop(s).")
	s.f.set("GET /api/v4/items/deployments", "HTTP 500 down")
	if err := s.run("list", "--json"); err != nil {
		t.Fatal(err)
	}
	v, err := jsonx.Parse(s.out.Bytes())
	l, ok := v.([]any)
	if err != nil || !ok || len(l) != 2 {
		t.Fatalf("valid JSON with every schedule: %v\n%s", err, s.out)
	}
	for _, it := range l {
		o := it.(*jsonx.Object)
		if got := strings.Join(o.Keys(), ","); got != "name,slots,before,deployments,groups,enabled,next,last" {
			t.Errorf("keys %s", got)
		}
		if !sEnabled(o) && o.Get("next") != "" {
			t.Error("a schedule that is off has a next run")
		}
	}
	if !strings.Contains(s.out.String(), `"next": "Tue 2026-11-03 14:58:00 CET",`) || !strings.Contains(s.out.String(), `"last": "Tue 2026-11-03 14:58 ok: Start requested for 2 desktop(s)."`) {
		t.Errorf("next and last:\n%s", s.out)
	}
	if len(s.f.calls) != 0 {
		t.Error("--json works without the server")
	}
}

// == 6 without systemd
func TestSchedWithoutSystemd(t *testing.T) {
	s := schedEnv(t, "linux", nil)
	s.w.missing["systemctl"] = true
	if err := s.run("add", "t-nosd", "--at", "mon 15:00", "--deployment", "win server"); err == nil || fexists(s.e.schedFile()) {
		t.Errorf("refused, and nothing saved: %v", err)
	}
}

// The unit folder: $XDG_CONFIG_HOME, else ~/.config.
func TestSchedUnitFolder(t *testing.T) {
	s := schedEnv(t, "linux", map[string]string{"XDG_CONFIG_HOME": ""})
	if err := s.run("add", "t-aso", "--at", "mon 15:00", "--deployment", schD1); err != nil {
		t.Fatal(err)
	}
	if !fexists(filepath.Join(s.e.Getenv("HOME"), ".config", "systemd", "user", "isardvdi-schedule-t-aso.timer")) {
		t.Error("not in ~/.config/systemd/user")
	}
}

// The program path in ExecStart: what systemd can't take is refused, before anything is saved.
func TestSchedExePath(t *testing.T) {
	for _, tc := range []struct {
		goos, path string
		ok         bool
	}{
		{"linux", "/opt/isardvdi/bin/isardvdi", true},
		{"linux", "/home/a b/isardvdi", false},
		{"linux", "/x/50%/isardvdi", false},
		{"linux", `/x/a"b`, false},
		{"linux", "relative/isardvdi", false},
		{"linux", "/x/\x1b[2J", false},
		{"windows", `C:\Users\Jo & Al\AppData\Local\isardvdi\isardvdi.exe`, true},
		{"windows", `\\server\share\isardvdi.exe`, true},
		{"windows", `C:\Users\%USERNAME%\isardvdi.exe`, false},
		{"windows", `isardvdi.exe`, false},
	} {
		s := schedEnv(t, tc.goos, nil)
		p := tc.path
		selfPath = func() (string, error) { return p, nil }
		_, err := s.e.schedExe()
		if (err == nil) != tc.ok {
			t.Errorf("%s %q: %v", tc.goos, tc.path, err)
		}
		if !tc.ok {
			if err := s.run("add", "t-aso", "--at", "mon 15:00", "--deployment", schD1); err == nil || fexists(s.e.schedFile()) {
				t.Errorf("%q: add went through: %v", tc.path, err)
			}
		}
	}
}

// == test_revoked.sh section 3: what a failed class start logs and notifies.
func TestSchedCauseAndHint(t *testing.T) {
	revoked := api.APIKeyRejected([]byte(`{"description_code":"api_key_revoked"}`))
	if got := schedCause(revoked); got != api.APIKeyRevokedMsg {
		t.Errorf("log line: the revoked sentence, one line: %q", got)
	}
	if h := schedHint(revoked); !strings.Contains(h, "no longer accepts the API key") || !strings.Contains(h, "apikey pull") {
		t.Errorf("notification: %q", h)
	}
	key := "The API key is in the system keyring, which can't be read now (locked, or no\ndesktop session, e.g. over SSH). Unlock the keyring, or run this from your desktop session."
	if got := schedCause(key); !strings.HasPrefix(got, "The API key is in the system keyring") {
		t.Errorf("keyring locked: logs the first line: %q", got)
	}
	if h := schedHint(key); !strings.Contains(h, "keyring") || !strings.Contains(h, "locked") {
		t.Errorf("keyring: %q", h)
	}
	// Maintenance: logged as such (not as a dead key), and the push says to start them later.
	maint := "Waiting...\n" + api.MaintenanceMsg + "\n"
	if got := schedCause(maint); got != api.MaintenanceMsg {
		t.Errorf("maintenance log line: %q", got)
	}
	if h := schedHint(maint); !strings.Contains(h, "under maintenance") || strings.Contains(h, "apikey") {
		t.Errorf("maintenance: %q", h)
	}
	if h := schedHint("HTTP 000 on GET /x: network error (curl exit 6)"); h != "No connection to the portal." {
		t.Errorf("network: %q", h)
	}
	for _, m := range []string{"API key expired on 2026-01-01 10:00. Open the portal", "The API key has expired.", "API key rejected (HTTP 401)."} {
		if h := schedHint(m); !strings.Contains(h, "apikey create") {
			t.Errorf("%q: %q", m, h)
		}
	}
	if h := schedHint("something odd <b>x</b>"); h != "See: isardvdi schedule list" {
		t.Errorf("anything else: %q", h)
	}
	if got := schedCause("a\nb\nlast\n"); got != "last" {
		t.Errorf("unknown output: the last line: %q", got)
	}
}

func TestSchedLogKeeps200(t *testing.T) {
	s := schedEnv(t, "linux", nil)
	for i := 0; i < 205; i++ {
		s.e.schedLog("t-aso", fmt.Sprintf("line %d\x1b[2J\nsecond", i))
	}
	b, _ := os.ReadFile(s.e.schedLogFile())
	l := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(l) != 200 || !strings.HasSuffix(l[199], "line 204[2J second") || !strings.HasSuffix(l[0], "line 5[2J second") {
		t.Errorf("%d lines, last %q", len(l), l[len(l)-1])
	}
}

func TestSchedMinutesLate(t *testing.T) {
	s := jsonx.NewObject()
	s.Put("slots", []any{"Tue 15:00", "Thu 16:00"})
	s.Put("before", 2)
	for _, tc := range []struct {
		at   time.Time
		want int
	}{
		{time.Date(2026, 11, 3, 14, 58, 0, 0, schCET), 0},
		{time.Date(2026, 11, 3, 16, 30, 0, 0, schCET), 92},
		{time.Date(2026, 11, 3, 14, 57, 0, 0, schCET), 7139}, // a minute early: last week's Thu was the last one
	} {
		if got := schedMinutesLate(s, tc.at); got != tc.want {
			t.Errorf("%v: %d, want %d", tc.at, got, tc.want)
		}
	}
	if n := schedNextRun(s, time.Date(2026, 11, 3, 14, 58, 0, 0, schCET)); !n.Equal(time.Date(2026, 11, 5, 15, 58, 0, 0, schCET)) {
		t.Errorf("next after a start: %v", n)
	}
	if n := schedNextRun(s, time.Date(2026, 11, 6, 9, 0, 0, 0, schCET)); !n.Equal(time.Date(2026, 11, 10, 14, 58, 0, 0, schCET)) {
		t.Errorf("next wraps to the next week: %v", n)
	}
}

// == Windows: Task Scheduler
type taskDoc struct {
	XMLName  xml.Name `xml:"Task"`
	Triggers []struct {
		Start string `xml:"StartBoundary"`
		Days  struct {
			Inner string `xml:",innerxml"`
		} `xml:"ScheduleByWeek>DaysOfWeek"`
		Weeks int `xml:"ScheduleByWeek>WeeksInterval"`
	} `xml:"Triggers>CalendarTrigger"`
	UserID    string `xml:"Principals>Principal>UserId"`
	LogonType string `xml:"Principals>Principal>LogonType"`
	Settings  struct {
		StartWhenAvailable, DisallowStartIfOnBatteries, StopIfGoingOnBatteries, Enabled string
		ExecutionTimeLimit, MultipleInstancesPolicy                                     string
	} `xml:"Settings"`
	Command   string `xml:"Actions>Exec>Command"`
	Arguments string `xml:"Actions>Exec>Arguments"`
}

func parseTask(t *testing.T, s string) taskDoc {
	t.Helper()
	if !strings.HasPrefix(s, `<?xml version="1.0" encoding="UTF-16"?>`) {
		t.Errorf("declaration: %.60q", s)
	}
	var d taskDoc
	body := s[strings.Index(s, "?>")+2:]
	if err := xml.Unmarshal([]byte(body), &d); err != nil {
		t.Fatalf("task XML: %v\n%s", err, s)
	}
	return d
}

func TestSchedWindowsTasks(t *testing.T) {
	s := schedEnv(t, "windows", map[string]string{"USERDOMAIN": "LAPTOP", "USERNAME": "jo"})
	selfPath = func() (string, error) { return `C:\Users\Jo & Al\AppData\Local\isardvdi\isardvdi.exe`, nil }
	if err := s.run("add", "t-aso", "--at", "tue 15:00", "--at", "mon 00:01", "--deployment", "win server"); err != nil {
		t.Fatalf("%v\n%s", err, s.errb)
	}
	const tn = `\IsardVDI\isardvdi-schedule-t-aso`
	if len(s.w.schtasks) < 1 || !regexp.MustCompile(`^/Create /XML .*task-t-aso\.xml /TN \\IsardVDI\\isardvdi-schedule-t-aso /F$`).MatchString(s.w.schtasks[0]) {
		t.Errorf("schtasks: %q", s.w.schtasks)
	}
	if len(s.w.sysctl) != 0 {
		t.Error("systemctl on Windows")
	}
	if m, _ := filepath.Glob(filepath.Join(s.e.Dir, "task-*")); len(m) != 0 {
		t.Errorf("the XML file is left behind: %v", m)
	}
	d := parseTask(t, s.w.tasks[tn])
	if len(d.Triggers) != 2 || d.Triggers[0].Start != "2025-01-06T23:59:00" || !strings.Contains(d.Triggers[0].Days.Inner, "<Sunday />") ||
		d.Triggers[1].Start != "2025-01-06T14:58:00" || !strings.Contains(d.Triggers[1].Days.Inner, "<Tuesday />") || d.Triggers[1].Weeks != 1 {
		t.Errorf("one weekly trigger per slot, minus 2 min, local time: %+v", d.Triggers)
	}
	st := d.Settings
	if st.StartWhenAvailable != "false" || st.DisallowStartIfOnBatteries != "false" || st.StopIfGoingOnBatteries != "false" || st.Enabled != "true" || st.ExecutionTimeLimit != "PT15M" {
		t.Errorf("settings: %+v", st)
	}
	if d.LogonType != "InteractiveToken" || d.UserID != `LAPTOP\jo` {
		t.Errorf("only while logged on, no password: %q %q", d.LogonType, d.UserID)
	}
	if d.Command != `"C:\Users\Jo & Al\AppData\Local\isardvdi\isardvdi.exe"` || d.Arguments != "schedule run t-aso --from-timer" {
		t.Errorf("action: %q %q", d.Command, d.Arguments)
	}
	if !strings.Contains(s.w.tasks[tn], "Jo &amp; Al") {
		t.Error("& not escaped")
	}

	if err := s.run("disable", "t-aso"); err != nil || parseTask(t, s.w.tasks[tn]).Settings.Enabled != "false" {
		t.Errorf("disable: the task is kept, switched off: %v", err)
	}
	if err := s.run("list", "--json"); err != nil || !strings.Contains(s.out.String(), `"next": ""`) {
		t.Errorf("off: no next run: %v\n%s", err, s.out)
	}
	s.run("enable", "t-aso")
	*s.now = time.Date(2026, 11, 3, 9, 0, 0, 0, schCET)
	if err := s.run("list"); err != nil || !strings.Contains(s.out.String(), "  next:    Tue 2026-11-03 14:58:00 CET") || s.w.schtasks[0] != "/Query /TN "+tn {
		t.Errorf("next, from the slots: %v %q\n%s", err, s.w.schtasks, s.out)
	}
	s.w.noTask = true
	if s.run("list"); !strings.Contains(s.out.String(), "  next:    -") {
		t.Errorf("task missing: no next run:\n%s", s.out)
	}
	s.w.noTask = false

	if err := s.run("edit", "t-aso", "--rename", "t-new"); err != nil || len(s.w.schtasks) < 2 || s.w.schtasks[0] != "/Delete /TN "+tn+" /F" || !strings.HasSuffix(s.w.schtasks[1], `/TN \IsardVDI\isardvdi-schedule-t-new /F`) {
		t.Errorf("rename: %v %q", err, s.w.schtasks)
	}

	before, _ := os.ReadFile(s.e.schedFile())
	s.w.failOn = "/Create"
	err := s.run("add", "t-bd", "--at", "mon 15:00", "--deployment", "win server")
	after, _ := os.ReadFile(s.e.schedFile())
	if err == nil || !strings.Contains(err.Error(), "Task Scheduler refused") || !bytes.Equal(before, after) || !strings.Contains(s.errb.String(), "malformed") {
		t.Errorf("refused: file unchanged: %v\n%s", err, s.errb)
	}
	if last := s.w.schtasks[len(s.w.schtasks)-1]; last != `/Delete /TN \IsardVDI\isardvdi-schedule-t-bd /F` {
		t.Errorf("no task left: %q", s.w.schtasks)
	}
	// A refused rename: the old task is created again from the file, the new one deleted.
	err = s.run("edit", "t-new", "--rename", "t-y")
	if err == nil || !strings.Contains(strings.Join(s.w.schtasks, "\n"), `/Delete /TN \IsardVDI\isardvdi-schedule-t-y /F`) {
		t.Errorf("refused rename: %v %q", err, s.w.schtasks)
	}
	s.w.failOn = ""
	if err := s.run("edit", "t-new", "--before", "3"); err != nil || !strings.HasSuffix(s.w.schtasks[0], `isardvdi-schedule-t-new /F`) {
		t.Errorf("t-new still there: %v %q", err, s.w.schtasks)
	}
	if err := s.run("remove", "t-new"); err != nil || s.w.schtasks[0] != `/Delete /TN \IsardVDI\isardvdi-schedule-t-new /F` {
		t.Errorf("remove: %v %q", err, s.w.schtasks)
	}
	s.w.missing["schtasks.exe"] = true
	if err := s.run("add", "t-bd", "--at", "mon 15:00", "--deployment", "win server"); err == nil || !strings.Contains(err.Error(), "Task Scheduler") {
		t.Errorf("no schtasks: %v", err)
	}
}

// The XML stays well-formed and the exe path is one quoted Command whatever the path holds.
func TestTaskXMLEscapes(t *testing.T) {
	s := jsonx.NewObject()
	s.Put("slots", []any{"Wed 08:00"})
	s.Put("before", 0)
	s.Put("enabled", true)
	x := taskXML("t-x", s, `C:\a<b>&'c\isardvdi.exe`, "", "o'neil & <co>")
	d := parseTask(t, x)
	if d.Command != `"C:\a<b>&'c\isardvdi.exe"` || d.UserID != "o'neil & <co>" || d.Triggers[0].Start != "2025-01-06T08:00:00" {
		t.Errorf("%+v", d)
	}
	if strings.Contains(taskXML("t-x", s, `C:\x.exe`, "", ""), "<UserId>") {
		t.Error("no user: no UserId")
	}
	b := utf16LE("a\né")
	if !bytes.Equal(b, []byte{0xFF, 0xFE, 'a', 0, '\r', 0, '\n', 0, 0xE9, 0}) {
		t.Errorf("utf16LE: % x", b)
	}
}

// == notifications
func TestSchedNotify(t *testing.T) {
	s := schedEnv(t, "linux", nil)
	s.e.schedNotify("t-aso", "Start requested for 2 desktop(s).", "normal")
	if len(s.w.notify) != 1 || s.w.notify[0] != "IsardVDI: t-aso|Start requested for 2 desktop(s).|normal" {
		t.Errorf("notify-send: %v", s.w.notify)
	}
	s2 := schedEnv(t, "linux", map[string]string{"DISPLAY": ""})
	s2.e.schedNotify("t-aso", "x", "normal")
	if len(s2.w.notify) != 0 {
		t.Error("no desktop: no notification")
	}
	s2.w.missing["notify-send"] = true
	s2.e.Getenv = func(k string) string { return map[string]string{"WAYLAND_DISPLAY": "wayland-0"}[k] }
	s2.e.schedNotify("t-aso", "x", "normal") // no notify-send: nothing, no error

	w := schedEnv(t, "windows", nil)
	body := `FAILED "; Remove-Item C:\ -Recurse; $(calc) <b>x</b>`
	w.e.schedNotify("t-aso", body, "critical")
	if len(w.w.toasts) != 1 {
		t.Fatalf("no toast")
	}
	c := w.w.toasts[0]
	if strings.Contains(strings.Join(c.Args, " "), "calc") {
		t.Error("the text is on PowerShell's command line")
	}
	i := len(c.Args) - 1
	if c.Args[i-1] != "-EncodedCommand" {
		t.Fatalf("args %q", c.Args)
	}
	raw, _ := base64.StdEncoding.DecodeString(c.Args[i])
	u := make([]uint16, len(raw)/2)
	for j := range u {
		u[j] = uint16(raw[2*j]) | uint16(raw[2*j+1])<<8
	}
	if string(utf16.Decode(u)) != toastScript {
		t.Error("the script is not the fixed one")
	}
	if !strings.Contains(toastScript, "CreateTextNode($env:ISARDVDI_TOAST_BODY)") {
		t.Error("the body must go in as a text node")
	}
	env := strings.Join(c.Env, "\n")
	if !strings.Contains(env, "ISARDVDI_TOAST_BODY="+body) || !strings.Contains(env, "ISARDVDI_TOAST_TITLE=IsardVDI: t-aso") {
		t.Errorf("text through the environment: %q", c.Env)
	}
}

// == 7 dispatch
func TestSchedDispatch(t *testing.T) {
	for _, n := range []string{"schedule", "schedules", "sched"} {
		if sp, ok := Lookup(n); !ok || sp.Name != "schedule" {
			t.Errorf("%s not dispatched", n)
		}
	}
	s := schedEnv(t, "linux", nil)
	if err := Schedule(s.e, []string{"ls"}); err != nil {
		t.Error(err)
	}
	_ = io.Discard
}

func TestSchedWindowsTaskUsesTheSID(t *testing.T) {
	s := schedEnv(t, "windows", map[string]string{"USERDOMAIN": "AzureAD", "USERNAME": "Jo Pi"})
	selfPath = func() (string, error) { return `C:\Users\jo\isardvdi.exe`, nil }
	old := userSID
	userSID = func() string { return "S-1-12-1-111-222-333-444" }
	defer func() { userSID = old }()
	if err := s.run("add", "t-sid", "--at", "tue 15:00", "--deployment", "x"); err != nil {
		t.Fatalf("%v\n%s", err, s.errb)
	}
	if d := parseTask(t, s.w.tasks[`\IsardVDI\isardvdi-schedule-t-sid`]); d.UserID != "S-1-12-1-111-222-333-444" {
		t.Errorf("UserId %q", d.UserID)
	}
}

// A timer doesn't get this shell's ISARDVDI_CONFIG_DIR: scheduling from another folder is refused,
// with nothing written.
func TestSchedRefusesACustomConfigDir(t *testing.T) {
	for _, goos := range []string{"linux", "windows"} {
		s := schedEnv(t, goos, map[string]string{"ISARDVDI_CONFIG_DIR": "/elsewhere"})
		err := s.run("add", "t-cd", "--at", "tue 15:00", "--deployment", "win server")
		if err == nil || !strings.Contains(err.Error(), "Unset ISARDVDI_CONFIG_DIR") || len(s.w.schtasks)+len(s.w.sysctl) != 0 {
			t.Errorf("%s: %v %q %q", goos, err, s.w.schtasks, s.w.sysctl)
		}
		if b, _ := os.ReadFile(filepath.Join(s.e.Dir, "schedules.json")); strings.Contains(string(b), "t-cd") {
			t.Errorf("%s: the schedule was kept: %s", goos, b)
		}
	}
}
