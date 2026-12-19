package commands

// What ssh, tunnel, console and viewer share: starting the target when needed, running an
// external program in the foreground (ssh, a viewer) with Ctrl-C reaching it, and the per-user
// private folder for files that hold connection secrets.

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jvidal86/isardvdi-cli/internal/sanitize"
)

// Seams for what touches the network or the machine outside Env (tests replace them).
var (
	// connDial: can a TCP connection to addr be opened within timeout?
	connDial = func(addr string, timeout time.Duration) error {
		c, err := net.DialTimeout("tcp", addr, timeout)
		if err == nil {
			c.Close()
		}
		return err
	}
	// connListen: can this program listen on addr (127.0.0.1:PORT)?
	connListen = func(addr string) error {
		l, err := net.Listen("tcp", addr)
		if err == nil {
			l.Close()
		}
		return err
	}
	// connIfaces: this computer's network interfaces (name, up, IPv4 addresses).
	connIfaces = func() ([]connIface, error) {
		l, err := net.Interfaces()
		if err != nil {
			return nil, err
		}
		var out []connIface
		for _, i := range l {
			ci := connIface{Name: i.Name, Up: i.Flags&net.FlagUp != 0}
			addrs, _ := i.Addrs()
			for _, a := range addrs {
				if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
					ci.Addrs = append(ci.Addrs, n.IP.To4().String())
				}
			}
			out = append(out, ci)
		}
		return out, nil
	}
)

type connIface struct {
	Name  string
	Up    bool
	Addrs []string
}

// ensureStarted starts the target if it is Stopped or Failed (refused when noStart), then waits
// until it is Started, and has its IP when needIP. It returns the IP ("null" if none), or
// errStartTimeout for the caller to say what to check.
func (e *Env) ensureStarted(t *target, timeout time.Duration, noStart, needIP bool) (string, error) {
	d, err := e.now(t)
	if err != nil {
		return "", err
	}
	s, addr := state(d), ip(d)
	if s == "Started" && (!needIP || addr != "null") {
		return addr, nil
	}
	if s != "Started" {
		if noStart {
			return "", fmt.Errorf("Desktop not Started (state=%s). --no-start requested, refusing to start.", s)
		}
		if s == "Stopped" || s == "Failed" {
			e.Notef("Desktop is %s — starting it...", s)
			c, err := e.API()
			if err != nil {
				return "", err
			}
			if _, err := c.Call("PUT", "/api/v4/item/desktop/"+t.ID+"/start", nil); err != nil {
				return "", err
			}
		} else {
			e.Notef("Desktop is %s — waiting for it to come up...", s)
		}
	}
	return e.waitStarted(t, timeout, needIP)
}

// runChild runs an interactive program (ssh, a viewer) in the foreground on this terminal and
// waits for it. Ctrl-C reaches the child (the terminal, or the Windows console, sends it to
// every process on it) while this program catches it, so it stays alive to clean up after the
// child (temporary files) and to pass on its exit status. signal.Ignore is never used: on Unix
// children inherit an ignored SIGINT, and Ctrl-C would then not stop ssh -N.
func (e *Env) runChild(c *exec.Cmd) error {
	if c.Stdin == nil {
		c.Stdin = e.In
	}
	if c.Stdout == nil {
		c.Stdout = e.Out
	}
	if c.Stderr == nil {
		c.Stderr = e.Err
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	return e.run(c)
}

// startDetached launches a program that should outlive this one (a browser opener).
func (e *Env) startDetached(c *exec.Cmd) error {
	if e.Exec != nil {
		return e.Exec(c)
	}
	if err := c.Start(); err != nil {
		return err
	}
	go c.Wait()
	return nil
}

// childStatus turns a finished child's error into the exit status to pass on: nil for 0, an
// ExitError with its code, or the error itself when the program could not run at all. A child
// killed by a signal (Ctrl-C) exits 130, as a shell reports it.
func childStatus(err error) error {
	if err == nil {
		return nil
	}
	var ec interface{ ExitCode() int }
	if errors.As(err, &ec) {
		code := ec.ExitCode()
		if code < 0 {
			code = 130
		}
		return &ExitError{Code: code}
	}
	return err
}

// childEnv is this program's environment with the given variables replaced (NAME=VALUE).
func childEnv(set ...string) []string {
	drop := map[string]bool{}
	for _, kv := range set {
		k, _, _ := strings.Cut(kv, "=")
		drop[strings.ToUpper(k)] = true
	}
	var out []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if !drop[strings.ToUpper(k)] {
			out = append(out, kv)
		}
	}
	return append(out, set...)
}

// runtimeDir is the private per-user folder for short-lived files holding connection secrets
// (SPICE password, RDP gateway token): never a predictable name in a shared /tmp. Linux:
// XDG_RUNTIME_DIR (a tmpfs only the user can enter), else the settings folder. Windows:
// %LOCALAPPDATA%\isardvdi-cli (not roaming, not synced), else the settings folder.
func (e *Env) runtimeDir() string {
	if e.goos() == "windows" {
		if d := e.Getenv("LOCALAPPDATA"); d != "" {
			return filepath.Join(d, "isardvdi-cli")
		}
		return e.Dir
	}
	if d := e.Getenv("XDG_RUNTIME_DIR"); d != "" {
		return d
	}
	return e.Dir
}

// findProgram finds a program on PATH, else in the first of the given full paths that exists.
func (e *Env) findProgram(name string, fallbacks ...string) (string, bool) {
	if p, err := e.lookPath(name); err == nil {
		return p, true
	}
	for _, p := range fallbacks {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p, true
		}
	}
	return "", false
}

// winSystemDirs: where Windows keeps its own programs. A 32-bit program on 64-bit Windows sees
// SysWOW64 as System32 (no OpenSSH there): Sysnative is the real one.
func (e *Env) winSystemDirs() []string {
	root := e.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return []string{filepath.Join(root, "Sysnative"), filepath.Join(root, "System32")}
}

// portNum reads a port as bash's valid_port does: 1-5 digits, leading zeros allowed (decimal).
func portNum(s string) (int, bool) {
	if len(s) < 1 || len(s) > 5 {
		return 0, false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	n, _ := strconv.Atoi(s)
	return n, n >= 1 && n <= 65535
}

// sshUserRe: a login name that can't turn "user@host" into an ssh option or a second argument.
var sshUserRe = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]*$`)

func checkSSHUser(u string) error {
	if !sshUserRe.MatchString(u) || len(u) > 64 {
		return fmt.Errorf("Invalid SSH user \"%s\": letters, digits, . _ - (not starting with -).", sanitize.Clean(u))
	}
	return nil
}

// shellQuote quotes a word for a hint the user may copy into a shell.
func shellQuote(s string) string {
	if regexp.MustCompile(`^[A-Za-z0-9._/:=@%+-]+$`).MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
