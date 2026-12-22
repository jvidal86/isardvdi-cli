package commands

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jvidal86/isardvdi-cli/internal/api"
	"github.com/jvidal86/isardvdi-cli/internal/auth"
	"github.com/jvidal86/isardvdi-cli/internal/config"
	"github.com/jvidal86/isardvdi-cli/internal/secrets"
	"github.com/jvidal86/isardvdi-cli/internal/sso"
)

const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjk5OTk5OTk5OTl9.c2ln"

// fakeSSO answers each sign-in from a script: one error (nil = success) per call.
type fakeSSO struct {
	answers []error
	calls   []sso.Options
}

func (f *fakeSSO) login(_ context.Context, o sso.Options) (string, error) {
	f.calls = append(f.calls, o)
	if len(f.answers) == 0 {
		return jwt, nil
	}
	err := f.answers[0]
	f.answers = f.answers[1:]
	if err != nil {
		return "", err
	}
	return jwt, nil
}

func (f *fakeSSO) visible() []bool {
	var v []bool
	for _, o := range f.calls {
		v = append(v, o.Visible)
	}
	return v
}

// signinEnv: a settings folder (with a config unless noConfig), a file-only secret store, and the
// fake sign-in.
func signinEnv(t *testing.T, input string, noConfig bool, answers ...error) (*Env, *fakeSSO, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	dir := t.TempDir()
	if !noConfig {
		if err := config.Save(dir, &config.Config{URL: "https://isard.example.cat", Username: "ana@example.cat", SSHUser: "isard"}); err != nil {
			t.Fatal(err)
		}
	}
	noMaintenance(t, false)
	f := &fakeSSO{answers: answers}
	var out, errb bytes.Buffer
	e := &Env{In: strings.NewReader(input), Out: &out, Err: &errb, Dir: dir,
		Getenv: func(string) string { return "" }, Now: time.Now, SSO: f.login,
		Terminal: func() bool { return true }}
	e.store = &secrets.Store{Dir: dir} // files only: never the user's keyring
	return e, f, &out, &errb
}

func TestLoginSavesToken(t *testing.T) {
	e, f, out, _ := signinEnv(t, "", false)
	if err := Login(e, nil); err != nil {
		t.Fatal(err)
	}
	if v := f.visible(); len(v) != 1 || !v[0] {
		t.Errorf("sign-ins (visible?) = %v, want one visible", v)
	}
	if f.calls[0].User != "ana@example.cat" || f.calls[0].URL != "https://isard.example.cat" {
		t.Errorf("options %+v", f.calls[0])
	}
	if got, err := e.Store().Load(auth.TokenName); err != nil || got != jwt {
		t.Errorf("token %q, %v", got, err)
	}
	if !strings.Contains(out.String(), "Logged in.") {
		t.Errorf("out %q", out)
	}
}

func TestLoginRefusedWithAPIKey(t *testing.T) {
	e, f, _, _ := signinEnv(t, "", false)
	e.Store().Save(auth.APIKeyName, jwt)
	err := Login(e, nil)
	if err == nil || !strings.Contains(err.Error(), "API key") || len(f.calls) != 0 {
		t.Fatalf("err %v, %d sign-ins", err, len(f.calls))
	}
}

func TestLoginClosedWindowKeepsNoToken(t *testing.T) {
	e, _, _, _ := signinEnv(t, "", false, sso.ErrClosed)
	e.Store().Save(auth.TokenName, "old")
	if err := Login(e, nil); err == nil {
		t.Fatal("no error")
	}
	if e.Store().Exists(auth.TokenName) {
		t.Error("the old token is still there")
	}
}

func TestInitWritesConfigAndSignsIn(t *testing.T) {
	e, f, out, _ := signinEnv(t, " https://isard.example.cat/ \r\nana@example.cat\n\n", true)
	if err := Init(e, nil); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(e.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if c.URL != "https://isard.example.cat" || c.Username != "ana@example.cat" || c.SSHUser != "isard" {
		t.Errorf("config %+v", c)
	}
	if v := f.visible(); len(v) != 1 || !v[0] || f.calls[0].User != "ana@example.cat" {
		t.Errorf("sign-ins %v %+v", v, f.calls)
	}
	if got, _ := e.Store().Load(auth.TokenName); got != jwt {
		t.Errorf("token %q", got)
	}
	if !strings.Contains(out.String(), "no password is stored") {
		t.Errorf("out %q", out)
	}
}

func TestInitDefaultsOnEmptyInput(t *testing.T) {
	e, _, _, _ := signinEnv(t, "", true)
	if err := Init(e, nil); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(e.Dir)
	if err != nil || c.URL != DefaultURL || c.SSHUser != "isard" {
		t.Errorf("config %+v, %v", c, err)
	}
}

func TestInitRefusesPlainHTTP(t *testing.T) {
	for _, u := range []string{"http://isard.example.cat", "https://isard.example.cat/path", "isard.example.cat"} {
		e, f, _, _ := signinEnv(t, u+"\n\n\n", true)
		err := Init(e, nil)
		if err == nil || !strings.Contains(err.Error(), "https://host") || len(f.calls) != 0 {
			t.Errorf("%s: err %v, %d sign-ins", u, err, len(f.calls))
		}
		if _, err := os.Stat(config.File(e.Dir)); err == nil {
			t.Errorf("%s: config written", u)
		}
	}
}

func TestInitWithAPIKeySkipsSignIn(t *testing.T) {
	e, f, out, _ := signinEnv(t, "\n\n\n", true)
	e.Store().Save(auth.APIKeyName, jwt)
	if err := Init(e, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 0 || !strings.Contains(out.String(), "existing API key") {
		t.Errorf("%d sign-ins, out %q", len(f.calls), out)
	}
}

func TestSilentSignInFallsBackToBrowser(t *testing.T) {
	e, f, _, errb := signinEnv(t, "", false, sso.ErrInteractive, sso.ErrInteractive, nil)
	c, _ := e.Config()
	got, err := e.silentSignIn(c)
	if err != nil || got != jwt {
		t.Fatalf("%q, %v", got, err)
	}
	if v := f.visible(); len(v) != 3 || v[0] || v[1] || !v[2] {
		t.Errorf("sign-ins (visible?) = %v, want headless, headless, visible", v)
	}
	if !strings.Contains(errb.String(), "opening the browser") {
		t.Errorf("err %q", errb)
	}
}

func TestSilentSignInRetriesOnce(t *testing.T) {
	e, f, _, _ := signinEnv(t, "", false, sso.ErrInteractive, nil)
	c, _ := e.Config()
	if _, err := e.silentSignIn(c); err != nil || len(f.calls) != 2 || f.calls[1].Visible {
		t.Fatalf("err %v, sign-ins %v", err, f.visible())
	}
}

func TestSilentSignInWithoutTerminal(t *testing.T) {
	e, f, _, _ := signinEnv(t, "", false, sso.ErrInteractive, sso.ErrInteractive)
	e.Terminal = func() bool { return false }
	c, _ := e.Config()
	_, err := e.silentSignIn(c)
	if err == nil || !strings.Contains(err.Error(), "isardvdi login") || len(f.calls) != 2 {
		t.Fatalf("err %v, sign-ins %v", err, f.visible())
	}
}

// Through the API client: an expired cached token triggers the silent sign-in, and its token is
// cached for the next call.
func TestAPIUsesSilentSignIn(t *testing.T) {
	e, f, _, _ := signinEnv(t, "", false)
	c, err := e.API()
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Creds.JWT()
	if err != nil || got != jwt {
		t.Fatalf("%q, %v", got, err)
	}
	if v := f.visible(); len(v) != 1 || v[0] {
		t.Errorf("sign-ins (visible?) = %v, want one headless", v)
	}
	if cached, _ := e.Store().Load(auth.TokenName); cached != jwt {
		t.Errorf("cached %q", cached)
	}
}

// noMaintenance answers the maintenance question without a network.
func noMaintenance(t *testing.T, on bool) {
	saved := portalInMaintenance
	portalInMaintenance = func(string) bool { return on }
	t.Cleanup(func() { portalInMaintenance = saved })
}

// During maintenance no sign-in starts, silent or visible: a temporary error (exit 75).
func TestNoSignInDuringMaintenance(t *testing.T) {
	for name, run := range map[string]func(*Env) error{
		"login": func(e *Env) error { return Login(e, nil) },
		"init":  func(e *Env) error { return Init(e, nil) },
		"a command with an expired token": func(e *Env) error {
			c, _ := e.Config()
			_, err := e.silentSignIn(c)
			return err
		},
	} {
		e, f, _, _ := signinEnv(t, "https://isard.example.cat\n\n\n", false)
		noMaintenance(t, true)
		err := run(e)
		var he *api.HTTPError
		if !errors.As(err, &he) || !he.Temporary() || !strings.Contains(err.Error(), "maintenance") {
			t.Errorf("%s: %v", name, err)
		}
		if len(f.calls) != 0 {
			t.Errorf("%s: %d sign-ins started", name, len(f.calls))
		}
	}
}

func TestForgetDeletesTheDebugScreenshot(t *testing.T) {
	e, _, _, _ := signinEnv(t, "", false)
	f := filepath.Join(e.Dir, ssoDebugName)
	if err := os.WriteFile(f, []byte("png"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Forget(e, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(f); !os.IsNotExist(err) {
		t.Errorf("still there: %v", err)
	}
}
