//go:build windows

package commands

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/jvidal86/isardvdi-cli/internal/wgwin"
)

// Tests against the real Windows (Task Scheduler, services, adapters). They change the machine,
// so they run only where ISARDVDI_TEST_WINDOWS=1: the throwaway GitHub Actions runner (go.yml).

func realWindows(t *testing.T) {
	if os.Getenv("ISARDVDI_TEST_WINDOWS") != "1" {
		t.Skip("set ISARDVDI_TEST_WINDOWS=1 (throwaway Windows machine only)")
	}
}

func queryTask(name string) (string, error) {
	out, err := exec.Command("schtasks.exe", "/Query", "/TN", taskName(name), "/XML").CombinedOutput()
	return string(out), err
}

// schedule add/disable/enable/remove make, change and delete a real task from our XML.
func TestRealTaskScheduler(t *testing.T) {
	realWindows(t)
	s := schedEnv(t, "windows", map[string]string{
		"USERDOMAIN": os.Getenv("USERDOMAIN"), "USERNAME": os.Getenv("USERNAME"),
		"SystemRoot": os.Getenv("SystemRoot"),
	})
	s.e.Exec, s.e.LookPath = nil, nil // the real schtasks.exe
	selfPath = os.Executable          // a real program path (schedEnv restores the fake one)
	userSID = currentUserSID          // the real SID, as a user's task gets it
	const name = "t-ci"
	t.Cleanup(func() { exec.Command("schtasks.exe", "/Delete", "/TN", taskName(name), "/F").Run() })

	if err := s.run("add", name, "--at", "tue,thu 15:00", "--deployment", "win server"); err != nil {
		t.Fatalf("add: %v\n%s", err, s.errb)
	}
	x, err := queryTask(name)
	if err != nil {
		t.Fatalf("the task wasn't created: %v\n%s", err, x)
	}
	// Task Scheduler's export leaves out settings at their default (Enabled true,
	// StartWhenAvailable false): check those are not set otherwise.
	for _, want := range []string{"InteractiveToken", "schedule run " + name + " --from-timer", "T14:58:00", "<DaysOfWeek>"} {
		if !strings.Contains(x, want) {
			t.Errorf("task XML lacks %q:\n%s", want, x)
		}
	}
	for _, bad := range []string{"<StartWhenAvailable>true", "<Enabled>false"} {
		if strings.Contains(x, bad) {
			t.Errorf("task XML has %q:\n%s", bad, x)
		}
	}
	if err := s.run("disable", name); err != nil {
		t.Fatalf("disable: %v\n%s", err, s.errb)
	}
	if x, _ := queryTask(name); !strings.Contains(x, "<Enabled>false</Enabled>") { // the task's own setting
		t.Errorf("not disabled:\n%s", x)
	}
	if err := s.run("enable", name); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if err := s.run("list"); err != nil || !strings.Contains(s.out.String(), name) {
		t.Errorf("list: %v\n%s", err, s.out)
	}
	if err := s.run("remove", name); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, err := queryTask(name); err == nil {
		t.Errorf("the task is still there after remove")
	}
}

// Reading the WireGuard tunnel service's state needs no administrator rights, and a missing
// service is "not installed", not an error. The adapters can be listed.
func TestRealServiceAndAdapters(t *testing.T) {
	realWindows(t)
	svc, err := wgwin.QueryService(vpnWinService)
	if err != nil || svc.Installed || svc.Running {
		t.Errorf("%+v, %v", svc, err)
	}
	if _, err := wgwin.QueryService("EventLog"); err != nil { // one that always exists
		t.Errorf("EventLog: %v", err)
	}
	if a, err := wgwin.Adapters(); err != nil || len(a) == 0 {
		t.Errorf("adapters: %v %v", a, err)
	}
	t.Logf("elevated: %v", wgwin.IsElevated())
}
