//go:build !windows

package commands

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Ctrl-C while the child runs: the terminal sends SIGINT to the child and to this program. This
// program must survive it (to clean up and pass the child's status on). The "child" here sends
// SIGINT to its own process and gives it time to arrive, then exits as a child killed by Ctrl-C
// would. Only runChild's handler protects the process: TestCtrlCDoesNotKillUs runs this in a
// copy of the test binary, where a missing handler kills it.
func ctrlCExec(t *testing.T, run *cnRun) func(c *exec.Cmd) error {
	return func(c *exec.Cmd) error {
		run.cmds = append(run.cmds, c)
		if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
			t.Fatal(err)
		}
		time.Sleep(200 * time.Millisecond)
		return cnExitErr(-1)
	}
}

// ctrlCGuard keeps the test process alive across the SIGINTs the tests send, in case runChild's
// handler is gone (TestCtrlCDoesNotKillUs is the one that notices that).
func ctrlCGuard(t *testing.T) {
	if os.Getenv("ISARDVDI_CTRLC_CHILD") != "" {
		return
	}
	g := make(chan os.Signal, 8)
	signal.Notify(g, os.Interrupt)
	t.Cleanup(func() { time.Sleep(50 * time.Millisecond); signal.Stop(g) })
}

func TestCtrlCDoesNotKillUs(t *testing.T) {
	if os.Getenv("ISARDVDI_CTRLC_CHILD") != "" {
		t.Skip("in the child")
	}
	c := exec.Command(os.Args[0], "-test.run=^(TestCtrlCReachesTheChildAndTheConsoleCleansUp|TestCtrlCStopsATunnelWithItsStatus)$", "-test.v")
	c.Env = append(os.Environ(), "ISARDVDI_CTRLC_CHILD=1")
	out, err := c.CombinedOutput()
	if err != nil || strings.Count(string(out), "--- PASS") != 2 {
		t.Errorf("the test binary did not survive Ctrl-C (%v):\n%s", err, out)
	}
}

func TestCtrlCReachesTheChildAndTheConsoleCleansUp(t *testing.T) {
	p := newCNPortal()
	cnSpice(p, cnOwn)
	rt := t.TempDir()
	e, run := cnEnv(t, p, "linux", map[string]string{"XDG_RUNTIME_DIR": rt})
	ctrlCGuard(t)
	e.Exec = ctrlCExec(t, run)
	var xe *ExitError
	if err := Console(e, []string{"athena"}); !errors.As(err, &xe) || xe.Code != 130 {
		t.Fatalf("Ctrl-C: exit 130 as bash: %v", err)
	}
	if m, _ := filepath.Glob(filepath.Join(rt, "*")); len(m) != 0 {
		t.Errorf("the console file outlived Ctrl-C: %v", m)
	}
}

func TestCtrlCStopsATunnelWithItsStatus(t *testing.T) {
	p := newCNPortal()
	e, run := cnEnv(t, p, "linux", nil)
	ctrlCGuard(t)
	e.Exec = ctrlCExec(t, run)
	var xe *ExitError
	if err := Tunnel(e, []string{"athena", "15432:5432"}); !errors.As(err, &xe) || xe.Code != 130 {
		t.Errorf("%v", err)
	}
}

// signal.Ignore would be inherited by ssh (an ignored SIGINT stays ignored across exec), and
// Ctrl-C would then not stop a tunnel.
func TestNoSignalIgnore(t *testing.T) {
	for _, f := range []string{"connect.go", "ssh.go", "viewer.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "signal.Ignore(") {
			t.Errorf("%s uses signal.Ignore", f)
		}
	}
}
