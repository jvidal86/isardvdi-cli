package commands

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jvidal86/isardvdi-cli/internal/api"
	"github.com/jvidal86/isardvdi-cli/internal/auth"
	"github.com/jvidal86/isardvdi-cli/internal/browsertoken"
	"github.com/jvidal86/isardvdi-cli/internal/config"
	"github.com/jvidal86/isardvdi-cli/internal/secrets"
)

// Every test here uses a file-only secret store in a temporary folder, a fake portal, and fakes
// for the browser lookup, the terminal and ssh: never the real keyring, browser profiles or key.

var akNow = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

const akUID = "11111111-2222-3333-4444-555555555555"

func akTok(payload string) string {
	return "x." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".y"
}

func akKey(uid string, expIn time.Duration) string {
	return akTok(fmt.Sprintf(`{"type":"external","session_id":"api-key","exp":%d,"data":{"user_id":%q}}`, akNow.Add(expIn).Unix(), uid))
}

func akLogin(uid string, expIn time.Duration) string {
	return akTok(fmt.Sprintf(`{"type":"login","session_id":"s1","exp":%d,"data":{"user_id":%q,"name":"Me"}}`, akNow.Add(expIn).Unix(), uid))
}

// keyPortal is a fake IsardVDI for the API key routes. It logs "METHOD path|Bearer token|body".
type keyPortal struct {
	mu       sync.Mutex
	log      []string
	newKey   string // answer of PUT /authentication/api-key; "" = 503
	server   string // answer of GET get-api-key
	delCode  int    // status of DELETE expire-api-key (0 = 204)
	putCalls int
}

func (p *keyPortal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	p.log = append(p.log, r.Method+" "+r.URL.Path+"|"+r.Header.Get("Authorization")+"|"+string(body))
	switch {
	case r.Method == "PUT" && r.URL.Path == "/authentication/api-key":
		p.putCalls++
		if p.newKey == "" {
			http.Error(w, `{"error":"x"}`, 503)
			return
		}
		fmt.Fprint(w, p.newKey)
	case r.Method == "GET" && r.URL.Path == "/api/v4/item/user/get-api-key":
		fmt.Fprint(w, p.server)
	case r.Method == "DELETE" && r.URL.Path == "/api/v4/item/user/expire-api-key":
		if p.delCode != 0 {
			http.Error(w, `{"error":"x"}`, p.delCode)
			return
		}
		w.WriteHeader(204)
	default:
		http.NotFound(w, r)
	}
}

func (p *keyPortal) requests() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strings.Join(p.log, "\n")
}

type akEnv struct {
	*Env
	out, err       *bytes.Buffer
	vars           map[string]string
	p              *keyPortal
	finder         []string // calls of the browser lookup: "uid limit allowExpired"
	found          string   // what the browser lookup finds
	foundErr       error
	terminal       bool
	confirm        []string
	yes            bool
	pasted         string
	sso            *fakeSSO
	signInExpected bool
}

func newAKEnv(t *testing.T, p *keyPortal) *akEnv {
	t.Helper()
	srv := httptest.NewTLSServer(p)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	if err := config.Save(dir, &config.Config{URL: srv.URL, Username: "ana@example.cat", SSHUser: "isard"}); err != nil {
		t.Fatal(err)
	}
	cl := api.New(srv.URL, staticCreds{})
	cl.HTTP = srv.Client()
	a := &akEnv{out: &bytes.Buffer{}, err: &bytes.Buffer{}, p: p, foundErr: browsertoken.ErrNone, sso: &fakeSSO{},
		vars: map[string]string{"HOME": t.TempDir()}}
	a.Env = &Env{GOOS: "linux", In: strings.NewReader(""), Out: a.out, Err: a.err, Dir: dir, HTTP: cl,
		Getenv:   func(k string) string { return a.vars[k] },
		Now:      func() time.Time { return akNow },
		Terminal: func() bool { return a.terminal },
		Confirm:  func(q string) (bool, error) { a.confirm = append(a.confirm, q); return a.yes, nil },
		SSO:      (&fakeSSO{}).login,
		Exec:     func(c *exec.Cmd) error { t.Errorf("unexpected program: %v", c.Args); return errors.New("no") },
	}
	a.Env.store = &secrets.Store{Dir: dir} // files only: never the user's keyring
	saved := []any{findBrowserToken, readHidden, stdoutTerminal, qrTerminal, termSize, waitEnter, ifaceUp, exitInterrupted}
	t.Cleanup(func() {
		exitInterrupted = saved[7].(func())
		findBrowserToken = saved[0].(func(*Env, string, time.Duration, bool) (string, error))
		readHidden = saved[1].(func(string) (string, error))
		stdoutTerminal = saved[2].(func(*Env) bool)
		qrTerminal = saved[3].(func(*Env) bool)
		termSize = saved[4].(func(*Env) (int, int))
		waitEnter = saved[5].(func(string) error)
		ifaceUp = saved[6].(func(string) bool)
	})
	findBrowserToken = func(_ *Env, uid string, limit time.Duration, allowExpired bool) (string, error) {
		a.finder = append(a.finder, fmt.Sprintf("%s %v %v", uid, limit, allowExpired))
		return a.found, a.foundErr
	}
	readHidden = func(string) (string, error) { return a.pasted, nil }
	stdoutTerminal = func(*Env) bool { return false }
	qrTerminal = func(*Env) bool { return true }
	termSize = func(*Env) (int, int) { return 200, 100 }
	waitEnter = func(string) error { return nil }
	ifaceUp = func(string) bool { return false }
	exitInterrupted = func() { t.Error("unexpected exit 130") }
	t.Cleanup(func() {
		if len(a.sso.calls) != 0 && !a.signInExpected {
			t.Error("a SAML sign-in ran (it would log the web browser out)")
		}
	})
	return a
}

func (a *akEnv) setKey(t *testing.T, key string) {
	t.Helper()
	if err := a.Store().Save(auth.APIKeyName, key); err != nil {
		t.Fatal(err)
	}
}

func (a *akEnv) key() string {
	k, _ := a.Store().Load(auth.APIKeyName)
	return k
}

// ---- create --from-browser

func TestCreateFromBrowserFirstKeyAsksFirst(t *testing.T) {
	newKey := akKey(akUID, 90*24*time.Hour)
	a := newAKEnv(t, &keyPortal{newKey: `{"api_key":"` + newKey + `"}`})
	a.terminal, a.yes, a.found, a.foundErr = true, true, akLogin(akUID, time.Hour), nil
	a.Store().Save(auth.TokenName, "old-login-token")
	if err := Apikey(a.Env, []string{"create", "--from-browser"}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(a.finder, ";") != " 5m0s false" {
		t.Errorf("browser asked: %q (any account, 300 s)", a.finder)
	}
	if len(a.confirm) != 1 || !strings.Contains(a.confirm[0], "Create an API key for this account?") {
		t.Errorf("a first key must be confirmed: %q", a.confirm)
	}
	req := a.p.requests()
	if !strings.Contains(req, "PUT /authentication/api-key|Bearer "+a.found+`|{"expiration_minutes": 129600}`) {
		t.Errorf("request: %s", req)
	}
	if a.key() != newKey || a.Store().Exists(auth.TokenName) {
		t.Error("the new key must be stored and the login token forgotten")
	}
	if fi, _ := os.Stat(filepath.Join(a.Dir, "apikey")); fi == nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Error("key file must be private")
	}
	o := a.out.String()
	for _, want := range []string{"API key saved in", "keeps one key per account", "isardvdi apikey pull", "isardvdi apikey qr", "Don't create a key there"} {
		if !strings.Contains(o, want) {
			t.Errorf("missing %q in:\n%s", want, o)
		}
	}
	if strings.Contains(o+a.err.String(), newKey) || strings.Contains(o+a.err.String(), a.found) {
		t.Error("a key or a token was printed")
	}
	if !strings.Contains(a.err.String(), "Found the portal session of your web browser: Me.") {
		t.Errorf("stderr: %s", a.err)
	}
}

func TestCreateFromBrowserFirstKeyRefused(t *testing.T) {
	a := newAKEnv(t, &keyPortal{newKey: `{"api_key":"` + akKey(akUID, time.Hour) + `"}`})
	a.terminal, a.yes, a.found, a.foundErr = true, false, akLogin(akUID, time.Hour), nil
	err := Apikey(a.Env, []string{"create", "--from-browser"})
	if !errors.Is(err, errCancelled) || a.p.putCalls != 0 || a.Store().Exists(auth.APIKeyName) {
		t.Fatalf("%v, %d PUTs", err, a.p.putCalls)
	}
}

func TestCreateFromBrowserReplacingAKeyTakesOnlyThatAccount(t *testing.T) {
	newKey := akKey(akUID, 90*24*time.Hour)
	a := newAKEnv(t, &keyPortal{newKey: `{"api_key":"` + newKey + `"}`})
	a.setKey(t, akKey(akUID, 3*24*time.Hour))
	a.terminal, a.found, a.foundErr = true, akLogin(akUID, time.Hour), nil
	if err := Apikey(a.Env, []string{"create", "--from-browser", "--days", "7"}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(a.finder, ";") != akUID+" 5m0s false" || len(a.confirm) != 0 {
		t.Errorf("finder %q, confirm %q", a.finder, a.confirm)
	}
	if !strings.Contains(a.p.requests(), `{"expiration_minutes": 10080}`) || a.key() != newKey {
		t.Errorf("%s", a.p.requests())
	}
}

func TestCreateFromBrowserFallsBackToPasting(t *testing.T) {
	newKey := akKey(akUID, 90*24*time.Hour)
	a := newAKEnv(t, &keyPortal{newKey: `{"api_key":"` + newKey + `"}`})
	a.setKey(t, akKey(akUID, 3*24*time.Hour))
	a.terminal, a.foundErr = true, browsertoken.ErrSeveral
	a.pasted = "  " + akLogin(akUID, time.Hour) + "\n"
	if err := Apikey(a.Env, []string{"create", "--from-browser"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(a.err.String(), "Several IsardVDI accounts") || !strings.Contains(a.err.String(), "isardvdi_session") ||
		!strings.Contains(a.err.String(), "Token for: Me") || a.key() != newKey {
		t.Errorf("stderr:\n%s", a.err)
	}
	// Pasting another account's session: refused, nothing sent.
	b := newAKEnv(t, &keyPortal{newKey: `{"api_key":"` + newKey + `"}`})
	b.setKey(t, akKey(akUID, 3*24*time.Hour))
	b.terminal, b.GOOS = true, "windows"
	b.pasted = akLogin("someone-else", time.Hour)
	err := Apikey(b.Env, []string{"create", "--from-browser"})
	if err == nil || !strings.Contains(err.Error(), "another IsardVDI user") || b.p.putCalls != 0 {
		t.Fatalf("%v", err)
	}
	if !strings.Contains(b.err.String(), "of the current key account") || !strings.Contains(b.err.String(), "only Firefox") {
		t.Errorf("stderr:\n%s", b.err)
	}
}

func TestCreateFromBrowserBrowserHasAnotherAccount(t *testing.T) {
	a := newAKEnv(t, &keyPortal{newKey: `{"api_key":"` + akKey(akUID, time.Hour) + `"}`})
	a.setKey(t, akKey(akUID, 3*24*time.Hour))
	a.terminal, a.found, a.foundErr = true, akLogin("someone-else", time.Hour), nil
	a.pasted = "nothing"
	if err := Apikey(a.Env, []string{"create", "--from-browser"}); err == nil || a.p.putCalls != 0 {
		t.Fatalf("%v", err)
	}
	if strings.Contains(a.p.requests(), a.found) {
		t.Error("another account's session was sent to the server")
	}
}

func TestCreateFromBrowserPipedIn(t *testing.T) {
	newKey := akKey(akUID, 90*24*time.Hour)
	a := newAKEnv(t, &keyPortal{newKey: `{"api_key":"` + newKey + `"}`})
	a.In = strings.NewReader(akLogin(akUID, time.Hour) + "\n")
	if err := Apikey(a.Env, []string{"create", "--from-browser"}); err != nil {
		t.Fatal(err)
	}
	if len(a.finder) != 0 || len(a.confirm) != 0 || a.key() != newKey {
		t.Errorf("piped in: exactly that token, no browser, no question (%q %q)", a.finder, a.confirm)
	}
	// No session and no terminal (</dev/null): refuses cleanly.
	b := newAKEnv(t, &keyPortal{newKey: `{"api_key":"` + newKey + `"}`})
	if err := Apikey(b.Env, []string{"create", "--from-browser"}); err == nil || b.p.putCalls != 0 || b.Store().Exists(auth.APIKeyName) {
		t.Fatalf("%v", err)
	}
}

func TestCheckPortalToken(t *testing.T) {
	cases := map[string]string{
		"not-a-jwt":                  "not a token",
		akKey(akUID, time.Hour):      "not a portal login token",
		akLogin(akUID, -time.Minute): "expired",
		akTok(`{"type":"login","session_id":"s","exp":"9999999999"}`): "expired",
		akLogin("other", time.Hour):                                   "another IsardVDI user",
	}
	for tkn, want := range cases {
		if err := checkPortalToken(tkn, akUID, akNow); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", tkn, err, want)
		}
	}
	float := akTok(fmt.Sprintf(`{"session_id":"s","exp":%d.7,"data":{"user_id":%q}}`, akNow.Unix()+60, akUID))
	if err := checkPortalToken(float, akUID, akNow); err != nil {
		t.Errorf("no type, float exp: %v", err)
	}
	if u := portalUser(akTok(`{"data":{"name":"a\u001b[2Jb"}}`)); strings.ContainsRune(u, 0x1b) {
		t.Errorf("portal_user must clean ESC: %q", u)
	}
	if u := portalUser(akTok(`{"data":{"user_id":"u9"}}`)); u != "u9" {
		t.Errorf("no name: the user id, got %q", u)
	}
}

// ---- create with a sign-in, and the server's answer

func TestCreateWithSignInUsesALoginToken(t *testing.T) {
	newKey := akKey(akUID, 90*24*time.Hour)
	a := newAKEnv(t, &keyPortal{newKey: `{"api_key":"` + newKey + `"}`})
	a.setKey(t, akKey(akUID, time.Hour)) // a key exists: creating needs a login token anyway
	a.signInExpected = true
	if err := Apikey(a.Env, []string{"create"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(a.p.requests(), "PUT /authentication/api-key|Bearer "+jwt+"|") {
		t.Errorf("must send the SAML sign-in's token: %s", a.p.requests())
	}
	if a.key() != newKey || a.Store().Exists(auth.TokenName) {
		t.Error("stored key / login token")
	}
}

func TestNewAPIKeyChecksTheAnswer(t *testing.T) {
	bad := map[string]string{
		"non-numeric exp":  `{"api_key":"` + akTok(`{"exp":"x","type":"external","session_id":"api-key"}`) + `"}`,
		"a login token":    `{"api_key":"` + akTok(`{"exp":1,"type":"login","session_id":"s"}`) + `"}`,
		"header injection": `{"api_key":"a.b.c\nX-Evil: 1"}`,
		"no key":           `{"error":"\u001b[2Jx"}`,
		"not JSON":         `<html>`,
	}
	for name, answer := range bad {
		a := newAKEnv(t, &keyPortal{newKey: answer})
		a.In = strings.NewReader(akLogin(akUID, time.Hour))
		a.setKey(t, "old")
		err := Apikey(a.Env, []string{"create", "--from-browser"})
		if err == nil || a.key() != "old" || strings.ContainsRune(err.Error(), 0x1b) {
			t.Errorf("%s: %v", name, err)
		}
	}
	a := newAKEnv(t, &keyPortal{newKey: `{"api_key":"` + akTok(`{"exp":1900000000,"type":"external","session_id":"api-key"}`) + `"}`})
	if _, err := newAPIKey(a.Env, tokenCreds("t"), 90, true); err != nil {
		t.Errorf("a real-looking key: %v", err)
	}
}

func TestCreateDays(t *testing.T) {
	for _, d := range [][]string{{"--days", "0"}, {"--days", "366"}, {"--days", "x"}, {"--days", "+5"}, {"--days"}, {"--bogus"}} {
		a := newAKEnv(t, &keyPortal{})
		if err := Apikey(a.Env, append([]string{"create"}, d...)); err == nil || a.p.putCalls != 0 {
			t.Errorf("%v: %v", d, err)
		}
	}
}

// ---- status, print, revoke

func TestStatus(t *testing.T) {
	a := newAKEnv(t, &keyPortal{})
	if err := Apikey(a.Env, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(a.out.String(), "No API key: using SAML login sessions") || a.p.requests() != "" {
		t.Errorf("no key:\n%s", a.out)
	}
	exp := akNow.Add(40 * 24 * time.Hour)
	a = newAKEnv(t, &keyPortal{server: fmt.Sprintf(`{"exists":true,"expires":%d.25}`, exp.Unix())})
	a.setKey(t, akKey(akUID, 40*24*time.Hour))
	if err := Apikey(a.Env, []string{"status"}); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("Local key:  in %s, expires %s\nServer key: expires %s\n",
		filepath.Join(a.Dir, "apikey"), auth.FormatEpoch(exp.Unix()), auth.FormatEpoch(exp.Unix()))
	if a.out.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", a.out, want)
	}
	a = newAKEnv(t, &keyPortal{server: `{"exists":false,"expires":0}`})
	a.setKey(t, akKey(akUID, time.Hour))
	Apikey(a.Env, []string{"status"})
	if !strings.Contains(a.out.String(), "Server key: none on record") {
		t.Errorf("%s", a.out)
	}
}

func TestPrint(t *testing.T) {
	a := newAKEnv(t, &keyPortal{})
	if err := Apikey(a.Env, []string{"print"}); err == nil || !strings.Contains(err.Error(), "No API key") {
		t.Errorf("%v", err)
	}
	k := akKey(akUID, time.Hour)
	a.setKey(t, k)
	stdoutTerminal = func(*Env) bool { return true }
	if err := Apikey(a.Env, []string{"print"}); err == nil || !strings.Contains(err.Error(), "Refusing") || a.out.Len() != 0 {
		t.Errorf("on a terminal: %v", err)
	}
	stdoutTerminal = func(*Env) bool { return false }
	if err := Apikey(a.Env, []string{"print"}); err != nil || a.out.String() != k {
		t.Errorf("into a pipe: %v %q", err, a.out)
	}
	// A keyring that has it but can't be read: an error, not an empty key.
	os.Remove(filepath.Join(a.Dir, "apikey"))
	config.WriteFile(filepath.Join(a.Dir, "apikey.in-keyring"), nil)
	a.out.Reset()
	if err := Apikey(a.Env, []string{"print"}); err == nil || !strings.Contains(err.Error(), "keyring") || a.out.Len() != 0 {
		t.Errorf("locked keyring: %v", err)
	}
}

func TestRevoke(t *testing.T) {
	a := newAKEnv(t, &keyPortal{})
	if err := Apikey(a.Env, []string{"revoke"}); err == nil {
		t.Error("no key: error")
	}
	a.setKey(t, akKey(akUID, time.Hour))
	if err := Apikey(a.Env, []string{"revoke"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(a.p.requests(), "DELETE /api/v4/item/user/expire-api-key") || a.Store().Exists(auth.APIKeyName) ||
		!strings.Contains(a.out.String(), "and the server's record of it") {
		t.Errorf("%s\n%s", a.p.requests(), a.out)
	}
	// The server can't remove its record: the local key goes anyway.
	b := newAKEnv(t, &keyPortal{delCode: 500})
	b.setKey(t, akKey(akUID, time.Hour))
	if err := Apikey(b.Env, []string{"delete"}); err != nil {
		t.Fatal(err)
	}
	if b.Store().Exists(auth.APIKeyName) || !strings.Contains(b.out.String(), "could not be removed") || !strings.Contains(b.err.String(), "HTTP 500") {
		t.Errorf("%s\n%s", b.out, b.err)
	}
	// Expired: the server's record has expired too; nothing is sent.
	c := newAKEnv(t, &keyPortal{})
	c.setKey(t, akKey(akUID, -time.Hour))
	Apikey(c.Env, []string{"revoke"})
	if c.p.requests() != "" || c.Store().Exists(auth.APIKeyName) || !strings.Contains(c.out.String(), "Deleted the expired API key") {
		t.Errorf("%s\n%s", c.p.requests(), c.out)
	}
	// An exp that isn't a number is never evaluated, and the key still goes.
	for _, exp := range []string{`"HOME[$(touch PWNED)]"`, `"1+1"`, `[1]`, `null`} {
		d := newAKEnv(t, &keyPortal{})
		d.setKey(t, akTok(`{"exp":`+exp+`,"type":"external","session_id":"api-key"}`))
		if err := Apikey(d.Env, []string{"revoke"}); err != nil || d.Store().Exists(auth.APIKeyName) {
			t.Errorf("exp %s: %v", exp, err)
		}
	}
}

func TestApikeyUsage(t *testing.T) {
	a := newAKEnv(t, &keyPortal{})
	for _, args := range [][]string{{"bogus"}, {"revoke", "x"}, {"status", "x"}, {"print", "x"}} {
		if err := Apikey(a.Env, args); err == nil || !strings.Contains(err.Error(), "Usage") {
			t.Errorf("%v: %v", args, err)
		}
	}
	if s, ok := Lookup("api-key"); !ok || s.Name != "apikey" || !s.NoHooks {
		t.Error("api-key alias, without the hooks")
	}
	if s, ok := Lookup("forget"); !ok || !s.NoHooks {
		t.Error("forget without the hooks")
	}
}

// ---- the hooks: automatic renewal and the expiry warning (bash: tests/test_apikey.sh)

func runHooksOn(a *akEnv, name string, args ...string) {
	migrateSecrets(a.Env)
	apikeyAutoRenew(a.Env, name, args)
	apikeyExpiryWarning(a.Env, name, args)
}

func TestRenewal(t *testing.T) {
	mine := akLogin(akUID, 10*time.Minute)
	keyBefore := akKey(akUID, 10*24*time.Hour)
	stamp := func(a *akEnv) string { return filepath.Join(a.Dir, renewStampName) }

	// 1. No browser token: fails quietly, the warning shows, the attempt is stamped.
	a := newAKEnv(t, &keyPortal{})
	a.setKey(t, keyBefore)
	runHooksOn(a, "list")
	if !strings.Contains(a.err.String(), "renews itself while the portal") || a.key() != keyBefore {
		t.Errorf("1: %s", a.err)
	}
	if _, err := os.Stat(stamp(a)); err != nil {
		t.Error("1: renew stamp not written")
	}
	if strings.Join(a.finder, ";") != akUID+" 30s false" {
		t.Errorf("1: browser asked %q (this account, 30 s)", a.finder)
	}

	// 2. Another user's token: not used, not even sent.
	a = newAKEnv(t, &keyPortal{newKey: `{"api_key":"` + akKey(akUID, 90*24*time.Hour) + `"}`})
	a.setKey(t, keyBefore)
	a.found, a.foundErr = akLogin("someone-else", time.Hour), nil
	runHooksOn(a, "list")
	if strings.Contains(a.err.String(), "Renewed") || a.key() != keyBefore || a.p.requests() != "" {
		t.Errorf("2: %s / %s", a.err, a.p.requests())
	}

	// 3. A matching token the server doesn't accept: no renewal, no crash, no noise.
	a = newAKEnv(t, &keyPortal{})
	a.setKey(t, keyBefore)
	a.found, a.foundErr = mine, nil
	runHooksOn(a, "list")
	if strings.Contains(a.err.String(), "Renewed") || a.key() != keyBefore ||
		!strings.Contains(a.p.requests(), "PUT /authentication/api-key|Bearer "+mine) || strings.Contains(a.err.String(), "HTTP") {
		t.Errorf("3: %s / %s", a.err, a.p.requests())
	}

	// 3b. The server answers with a new key: stored and announced.
	newKey := akKey(akUID, 90*24*time.Hour)
	a = newAKEnv(t, &keyPortal{newKey: `{"api_key":"` + newKey + `"}`})
	a.setKey(t, keyBefore)
	a.Store().Save(auth.TokenName, "x")
	a.found, a.foundErr = mine, nil
	runHooksOn(a, "list")
	if !strings.Contains(a.err.String(), "Renewed the API key") || a.key() != newKey || strings.Contains(a.err.String(), "Note:") {
		t.Errorf("3b: %s", a.err)
	}

	// 3c. Something that isn't an API key: nothing stored.
	a = newAKEnv(t, &keyPortal{newKey: `{"api_key":"` + akLogin(akUID, 90*24*time.Hour) + `"}`})
	a.setKey(t, keyBefore)
	a.found, a.foundErr = mine, nil
	runHooksOn(a, "list")
	if strings.Contains(a.err.String(), "Renewed") || a.key() != keyBefore {
		t.Errorf("3c: %s", a.err)
	}

	// 4. Throttled: within the hour the browser isn't asked again.
	a = newAKEnv(t, &keyPortal{})
	a.setKey(t, keyBefore)
	config.WriteFile(stamp(a), nil)
	os.Chtimes(stamp(a), akNow.Add(-59*time.Minute), akNow.Add(-59*time.Minute))
	runHooksOn(a, "list")
	if len(a.finder) != 0 {
		t.Error("4: not throttled")
	}
	os.Chtimes(stamp(a), akNow.Add(-61*time.Minute), akNow.Add(-61*time.Minute))
	runHooksOn(a, "list")
	if len(a.finder) != 1 {
		t.Error("4: an hour later it tries again")
	}

	// 5. Not yet in the renewal window: no attempt, no note.
	a = newAKEnv(t, &keyPortal{})
	a.setKey(t, akKey(akUID, 60*24*time.Hour))
	runHooksOn(a, "list")
	if len(a.finder) != 0 || strings.Contains(a.err.String(), "Note:") {
		t.Errorf("5: %q %s", a.finder, a.err)
	}

	// An expired key is renewed too (a browser session can still make a new one); no warning.
	a = newAKEnv(t, &keyPortal{newKey: `{"api_key":"` + newKey + `"}`})
	a.setKey(t, akKey(akUID, -time.Hour))
	a.found, a.foundErr = mine, nil
	runHooksOn(a, "list")
	if a.key() != newKey {
		t.Errorf("expired key not renewed: %s", a.err)
	}

	// 'vpn status' (the tray) runs without them; no config: quiet.
	a = newAKEnv(t, &keyPortal{})
	a.setKey(t, akKey(akUID, 24*time.Hour))
	runHooksOn(a, "vpn", "status")
	if len(a.finder) != 0 || a.err.Len() != 0 {
		t.Errorf("vpn status: %q %s", a.finder, a.err)
	}
	os.Remove(config.File(a.Dir))
	apikeyAutoRenew(a.Env, "list", nil)
	if len(a.finder) != 0 {
		t.Error("no config: no lookup")
	}
}

type fakeKeyring struct{ m map[string]string }

func (f *fakeKeyring) Set(s, n, v string) error { f.m[s+"/"+n] = v; return nil }
func (f *fakeKeyring) Get(s, n string) (string, error) {
	v, ok := f.m[s+"/"+n]
	if !ok {
		return "", secrets.ErrNotFound
	}
	return v, nil
}
func (f *fakeKeyring) Delete(s, n string) error { delete(f.m, s+"/"+n); return nil }

func TestMigrateSecretsMovesFilesIntoTheKeyring(t *testing.T) {
	a := newAKEnv(t, &keyPortal{})
	a.setKey(t, "k1")
	a.Store().Save(auth.TokenName, "t1")
	migrateSecrets(a.Env) // no keyring: nothing to do
	if a.err.Len() != 0 {
		t.Errorf("%s", a.err)
	}
	kr := &fakeKeyring{m: map[string]string{}}
	a.store.Keyring = kr
	migrateSecrets(a.Env)
	for _, n := range []string{"apikey", "token"} {
		if _, err := os.Stat(filepath.Join(a.Dir, n)); err == nil {
			t.Errorf("%s file left", n)
		}
	}
	if kr.m["isardvdi-cli/apikey"] != "k1" || kr.m["isardvdi-cli/token"] != "t1" || strings.Count(a.err.String(), "Moved") != 2 {
		t.Errorf("%v %s", kr.m, a.err)
	}
}

// ---- pull (bash: tests/test_web.sh "apikey pull")

func pullEnv(t *testing.T, sshOut string, sshErr error) (*akEnv, *[][]string) {
	a := newAKEnv(t, &keyPortal{})
	a.vars["DBUS_SESSION_BUS_ADDRESS"] = ""
	calls := &[][]string{}
	a.LookPath = func(n string) (string, error) {
		if n == "ssh" {
			return "/usr/bin/ssh", nil
		}
		return "", errors.New("not found")
	}
	a.Exec = func(c *exec.Cmd) error {
		*calls = append(*calls, append([]string{c.Path}, c.Args[1:]...))
		if c.Stdin != nil {
			t.Error("ssh must get no stdin")
		}
		io.WriteString(c.Stdout, sshOut)
		return sshErr
	}
	return a, calls
}

func TestPull(t *testing.T) {
	pc := akKey(akUID, 300*24*time.Hour)
	a, calls := pullEnv(t, pc+"\n", nil)
	a.setKey(t, akKey(akUID, time.Hour))
	if err := rememberWebPeer(a.Env, "isardvdi-peer"); err != nil {
		t.Fatal(err)
	}
	if err := Apikey(a.Env, []string{"pull"}); err != nil {
		t.Fatal(err)
	}
	if a.key() != pc || strings.Contains(a.out.String()+a.err.String(), pc) || !strings.Contains(a.out.String(), "Valid until") {
		t.Errorf("copied and stored, never printed:\n%s", a.out)
	}
	if fi, _ := os.Stat(filepath.Join(a.Dir, "apikey")); fi == nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Error("stored privately")
	}
	want := []string{"/usr/bin/ssh", "-T", "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "--", "isardvdi-peer",
		`p="$HOME/.local/bin/isardvdi"; [ -x "$p" ] || p=isardvdi; DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=/run/user/$(id -u)/bus}" exec "$p" apikey print`}
	if len(*calls) != 1 || strings.Join((*calls)[0], "\x00") != strings.Join(want, "\x00") {
		t.Errorf("ssh call:\n%q\nwant\n%q", *calls, want)
	}
	if !strings.HasSuffix((*calls)[0][len(want)-1], `exec "$p" apikey print`) {
		t.Error("runs 'apikey print' there")
	}

	refused := map[string]string{
		"a session":       akLogin(akUID, time.Hour),
		"another account": akKey("someone-else", time.Hour),
		"expired":         akKey(akUID, -time.Minute),
		"junk":            "a.b.c\nX-Evil: 1",
	}
	for name, out := range refused {
		b, _ := pullEnv(t, out, nil)
		b.setKey(t, akKey(akUID, time.Hour))
		old := b.key()
		rememberWebPeer(b.Env, "isardvdi-peer")
		err := Apikey(b.Env, []string{"pull"})
		if err == nil || b.key() != old || !strings.Contains(err.Error(), "nothing was changed") {
			t.Errorf("%s: %v", name, err)
		}
		if name == "another account" && !strings.Contains(err.Error(), "another IsardVDI account") {
			t.Errorf("%s: %v", name, err)
		}
	}

	c, _ := pullEnv(t, "", &ExitError{Code: 1})
	rememberWebPeer(c.Env, "isardvdi-peer")
	if err := Apikey(c.Env, []string{"pull"}); err == nil || !strings.Contains(err.Error(), "Couldn't get the API key") {
		t.Errorf("ssh failed: %v", err)
	}
	d, calls := pullEnv(t, pc, nil)
	if err := Apikey(d.Env, []string{"pull"}); err == nil || !strings.Contains(err.Error(), "web link") || len(*calls) != 0 {
		t.Errorf("no other computer: %v", err)
	}
}

func TestPullFromRemembersThePeer(t *testing.T) {
	pc := akKey(akUID, 300*24*time.Hour)
	a, calls := pullEnv(t, pc, nil)
	before, _ := os.ReadFile(config.File(a.Dir))
	if err := Apikey(a.Env, []string{"pull", "--from", "jvidal@pc.example"}); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(config.File(a.Dir))
	if string(after) != string(before)+"WEB_PEER=jvidal@pc.example\n" || !strings.Contains(a.err.String(), "Remembered the other computer") {
		t.Errorf("config:\n%s", after)
	}
	if got, _ := savedWebPeer(a.Env); got != "jvidal@pc.example" || (*calls)[0][7] != "jvidal@pc.example" {
		t.Errorf("peer %q", got)
	}
	if _, err := config.Load(a.Dir); err != nil {
		t.Errorf("config still loads: %v", err)
	}
	rememberWebPeer(a.Env, "other")
	after, _ = os.ReadFile(config.File(a.Dir))
	if strings.Count(string(after), "WEB_PEER=") != 1 {
		t.Errorf("replaced, not added:\n%s", after)
	}
	for _, bad := range []string{"-oProxyCommand=x", "a b", "h\nProxyCommand x", "u@", "x;id", "@h"} {
		b, calls := pullEnv(t, pc, nil)
		if err := Apikey(b.Env, []string{"pull", "--from", bad}); err == nil || len(*calls) != 0 {
			t.Errorf("destination %q: %v", bad, err)
		}
	}
}

func TestPeerSSHRunsOnlyItsFixedCommands(t *testing.T) {
	a, calls := pullEnv(t, "", nil)
	for _, w := range []string{"rm -rf ~", "apikey print; id", ""} {
		if err := peerSSH(a.Env, "h", w, nil, io.Discard); err == nil {
			t.Errorf("%q ran", w)
		}
	}
	if err := peerSSH(a.Env, "-oProxyCommand=x", "apikey print", nil, io.Discard); err == nil || len(*calls) != 0 {
		t.Error("an option as destination")
	}
}

func TestPeerSSHOnWindows(t *testing.T) {
	a, calls := pullEnv(t, "", nil)
	a.GOOS = "windows"
	a.LookPath = func(string) (string, error) { return "", errors.New("not on PATH") }
	root := t.TempDir()
	a.vars["SystemRoot"] = root
	if err := peerSSH(a.Env, "h", "apikey print", nil, io.Discard); err == nil || !strings.Contains(err.Error(), "Optional features") {
		t.Errorf("no OpenSSH client: %v", err)
	}
	ssh := filepath.Join(root, "System32", "OpenSSH", "ssh.exe")
	os.MkdirAll(filepath.Dir(ssh), 0o700)
	os.WriteFile(ssh, nil, 0o600)
	if err := peerSSH(a.Env, "h", "apikey print", nil, io.Discard); err != nil || (*calls)[0][0] != ssh {
		t.Errorf("built-in ssh.exe: %v %q", err, *calls)
	}
}

// The real browser lookup, on a fake home: finds a Firefox session, and never asks a keyring
// (no session bus in the fake environment).
func TestBrowserPortalTokenReadsTheFakeHome(t *testing.T) {
	a := newAKEnv(t, &keyPortal{})
	findBrowserToken = defaultFindBrowserToken
	cfg, _ := a.Config()
	home := a.vars["HOME"]
	a.vars["XDG_RUNTIME_DIR"] = t.TempDir()
	host := strings.Split(strings.TrimPrefix(cfg.URL, "https://"), ":")[0]
	mine := akLogin(akUID, time.Hour)
	db := filepath.Join(home, ".mozilla", "firefox", "p", "cookies.sqlite")
	os.MkdirAll(filepath.Dir(db), 0o700)
	writeFirefoxDB(t, db, host, mine)
	got, err := browserPortalToken(a.Env, akUID, 10*time.Second, false)
	if err != nil || got != mine {
		t.Fatalf("%v", err)
	}
	if _, err := browserPortalToken(a.Env, "someone-else", 10*time.Second, false); !errors.Is(err, browsertoken.ErrNone) {
		t.Errorf("another account: %v", err)
	}
}

// Ctrl-C during the browser lookup ends the command (130): no paste prompt, no request; in
// the hook, the command the user meant to stop doesn't run.
func TestBrowserLookupInterrupted(t *testing.T) {
	a := newAKEnv(t, &keyPortal{newKey: `{"api_key":"` + akKey(akUID, time.Hour) + `"}`})
	a.terminal, a.foundErr = true, errLookupInterrupted
	err := Apikey(a.Env, []string{"create", "--from-browser"})
	var xe *ExitError
	if !errors.As(err, &xe) || xe.Code != 130 || a.p.putCalls != 0 || strings.Contains(a.err.String(), "Paste") {
		t.Errorf("%v\n%s", err, a.err)
	}
	exited := false
	exitInterrupted = func() { exited = true }
	a.setKey(t, akKey(akUID, 24*time.Hour))
	apikeyAutoRenew(a.Env, "stop", nil)
	if !exited {
		t.Error("the hook must end the program on Ctrl-C")
	}
}
