// Package commands holds one file per isardvdi command. A command gets an Env and the
// arguments, and returns an error to print; it never touches the OS directly, so a change here
// is a change on every platform.
package commands

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/jvidal86/isardvdi-cli/internal/api"
	"github.com/jvidal86/isardvdi-cli/internal/auth"
	"github.com/jvidal86/isardvdi-cli/internal/config"
	"github.com/jvidal86/isardvdi-cli/internal/fsperm"
	"github.com/jvidal86/isardvdi-cli/internal/secrets"
	"github.com/jvidal86/isardvdi-cli/internal/sso"
	"github.com/jvidal86/isardvdi-cli/internal/tty"
)

// Env is everything a command needs. Tests fill it with fakes.
type Env struct {
	In       io.Reader
	Out, Err io.Writer
	Dir      string // settings folder
	Getenv   func(string) string
	Now      func() time.Time
	HTTP     *api.Client // set by tests; else built from the config
	// Terminal: someone can use a browser window and answer questions (stdin and stderr are a
	// terminal). SSO signs in; nil means sso.Login (tests set a fake).
	Terminal func() bool
	SSO      func(context.Context, sso.Options) (string, error)
	Sleep    func(time.Duration) // nil: time.Sleep (tests advance a fake clock)
	// Exec runs an external program (ssh, wg, nmcli, a viewer...) and waits for it; nil: c.Run().
	// Tests set a fake that records c.Path, c.Args, c.Env and plays the program.
	Exec func(c *exec.Cmd) error
	// LookPath finds a program; nil: exec.LookPath.
	LookPath func(string) (string, error)
	// Confirm asks a yes/no question on the terminal; nil: tty.Confirm. Tests set a fake.
	Confirm func(question string) (bool, error)
	// GOOS is the system the commands act for; "": runtime.GOOS. Tests set it to check the
	// other system's paths (which program, which arguments) from one machine.
	GOOS string

	cfg    *config.Config
	store  *secrets.Store
	client *api.Client
}

// NewEnv is the real environment.
func NewEnv() (*Env, error) {
	dir, err := config.Dir()
	if err != nil {
		return nil, err
	}
	// Secrets given in the environment are taken out of it: no child program (the browser, ssh,
	// a viewer, PowerShell) inherits them; the commands still read them through Getenv.
	hidden := map[string]string{}
	for _, k := range []string{"ISARDVDI_PASSWORD", "PORTAL_JWT"} {
		if v, ok := os.LookupEnv(k); ok {
			hidden[k] = v
			os.Unsetenv(k)
		}
	}
	getenv := func(k string) string {
		if v, ok := hidden[k]; ok {
			return v
		}
		return os.Getenv(k)
	}
	return &Env{In: os.Stdin, Out: os.Stdout, Err: os.Stderr, Dir: dir, Getenv: getenv, Now: time.Now,
		// As bash's [[ -t 0 ]]: questions go to the terminal itself (internal/tty), so stderr
		// sent to a log doesn't matter.
		Terminal: func() bool { return term.IsTerminal(int(os.Stdin.Fd())) },
	}, nil
}

// Notef prints a note to the user (stderr).
func (e *Env) Notef(format string, a ...any) { fmt.Fprintf(e.Err, format+"\n", a...) }

// Config loads the settings once, after making the settings folder private.
func (e *Env) Config() (*config.Config, error) {
	if e.cfg != nil {
		return e.cfg, nil
	}
	if err := e.checkWindowsDir(); err != nil {
		return nil, err
	}
	// As bash's secure_conf: the folder, the settings and every secret in it (a missing one is fine).
	for _, p := range []string{e.Dir, config.File(e.Dir), filepath.Join(e.Dir, auth.TokenName),
		filepath.Join(e.Dir, auth.APIKeyName), filepath.Join(e.Dir, "isard-vpn.conf"),
		ProfileDir(e.Dir), filepath.Join(e.Dir, bashProfileDir), filepath.Join(e.Dir, webSessionName)} {
		note, err := fsperm.Private(p)
		if err != nil {
			return nil, err
		}
		if note != "" {
			e.Notef("%s", note)
		}
	}
	c, err := config.Load(e.Dir)
	if err != nil {
		return nil, err
	}
	e.cfg = c
	return c, nil
}

// Store is the secret store.
func (e *Env) Store() *secrets.Store {
	if e.store == nil {
		e.store = secrets.New(e.Dir)
		e.store.Warn = func(m string) { e.Notef("%s", m) }
	}
	return e.store
}

// API is the client for the configured server.
func (e *Env) API() (*api.Client, error) {
	if e.HTTP != nil {
		return e.HTTP, nil
	}
	if e.client != nil {
		return e.client, nil
	}
	c, err := e.Config()
	if err != nil {
		return nil, err
	}
	a := &auth.Auth{Store: e.Store(), Getenv: e.Getenv, Now: e.Now,
		SignIn: func() (string, error) { return e.silentSignIn(c) }}
	e.client = api.New(c.URL, a)
	e.client.Note = func(m string) { e.Notef("%s", m) }
	return e.client, nil
}

// run runs an external program through Exec.
func (e *Env) run(c *exec.Cmd) error {
	if e.Exec != nil {
		return e.Exec(c)
	}
	return c.Run()
}

// lookPath finds a program through LookPath.
func (e *Env) lookPath(name string) (string, error) {
	if e.LookPath != nil {
		return e.LookPath(name)
	}
	return exec.LookPath(name)
}

// confirm asks a yes/no question through Confirm.
func (e *Env) confirm(q string) (bool, error) {
	if e.Confirm != nil {
		return e.Confirm(q)
	}
	return tty.Confirm(q)
}

// goos is the system the commands act for.
func (e *Env) goos() string {
	if e.GOOS != "" {
		return e.GOOS
	}
	return runtime.GOOS
}

// ExitError ends the program with Code, printing Msg first if it isn't empty. ssh and tunnel
// return it to pass on ssh's own exit status.
type ExitError struct {
	Code int
	Msg  string
}

func (x *ExitError) Error() string { return x.Msg }

// home is the user's home folder, from the environment (HOME; on Windows USERPROFILE), so tests
// can point it at a temporary folder. Every path outside e.Dir (~/.ssh, systemd units, the
// browser's profile...) must be built from home() or another e.Getenv value, never from
// os.UserHomeDir, so no test ever touches the real ones.
func (e *Env) home() (string, error) {
	h := e.Getenv("HOME")
	if e.goos() == "windows" {
		if p := e.Getenv("USERPROFILE"); p != "" {
			h = p
		}
	}
	if h == "" {
		return "", errors.New("No home folder: HOME (Windows: USERPROFILE) is not set.")
	}
	return h, nil
}

// checkWindowsDir: on Windows a folder's privacy comes from where it is (files under the user's
// profile are readable by the user, SYSTEM and administrators only), not from mode bits. A
// settings folder chosen with ISARDVDI_CONFIG_DIR elsewhere (D:\isard) inherits the drive's
// permissions, often "Authenticated Users: modify": another user could read the API key's
// neighbours (VPN key, web session) or point URL at their own server. Refused.
func (e *Env) checkWindowsDir() error {
	if e.goos() != "windows" || e.Getenv("ISARDVDI_CONFIG_DIR") == "" {
		return nil
	}
	dir := strings.ToLower(filepath.Clean(e.Dir))
	for _, v := range []string{"USERPROFILE", "APPDATA", "LOCALAPPDATA"} {
		root := e.Getenv(v)
		if root == "" {
			continue
		}
		root = strings.ToLower(filepath.Clean(root))
		if dir == root || strings.HasPrefix(dir, root+string(filepath.Separator)) {
			return nil
		}
	}
	return fmt.Errorf("Refusing to keep secrets in %s: it is outside your user folder, where other users\nmay be able to read or change them. Set ISARDVDI_CONFIG_DIR to a folder inside %%USERPROFILE%%.", e.Dir)
}
