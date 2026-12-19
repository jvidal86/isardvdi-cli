package commands

// The portal session of this computer's web browser (bash: browser_portal_token,
// check_portal_token, read_portal_token, portal_user). 'apikey create --from-browser' and the
// renewal hook use it here; the web command can reuse browserPortalToken and checkPortalToken.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"time"
	"unicode"

	"github.com/jvidal86/isardvdi-cli/internal/api"
	"github.com/jvidal86/isardvdi-cli/internal/auth"
	"github.com/jvidal86/isardvdi-cli/internal/browsertoken"
	"github.com/jvidal86/isardvdi-cli/internal/jsonx"
	"github.com/jvidal86/isardvdi-cli/internal/sanitize"
	"github.com/jvidal86/isardvdi-cli/internal/tty"
)

// browserPortalToken is the portal's login token from this computer's browsers: of user uid if
// given, else of the only account logged in (browsertoken.ErrSeveral otherwise). limit caps the
// time, keyring prompts included. allowExpired: an expired token too (up to a day), which the
// portal can still renew. Errors: browsertoken.ErrNone, ErrSeveral, or why it couldn't look.
func browserPortalToken(e *Env, uid string, limit time.Duration, allowExpired bool) (string, error) {
	return findBrowserToken(e, uid, limit, allowExpired)
}

// findBrowserToken is the lookup; tests replace it (the real one reads browser profiles and the
// keyring, which tests must never touch).
var findBrowserToken = defaultFindBrowserToken

func defaultFindBrowserToken(e *Env, uid string, limit time.Duration, allowExpired bool) (string, error) {
	c, err := e.Config()
	if err != nil {
		return "", err
	}
	home, err := e.home()
	if err != nil {
		return "", err
	}
	o := browsertoken.Options{URL: c.URL, UserID: uid, AllowExpired: allowExpired, GOOS: e.goos(),
		Home: home, ConfigHome: e.Getenv("XDG_CONFIG_HOME"), AppData: e.Getenv("APPDATA"),
		LocalAppData: e.Getenv("LOCALAPPDATA"), TempDir: e.Getenv("XDG_RUNTIME_DIR"), Now: e.Now}
	if inWSL(e) {
		o.WSLAppData = wslAppData(e)
	}
	if e.Getenv("DBUS_SESSION_BUS_ADDRESS") != "" {
		o.Passwords = browsertoken.SystemPasswords
	}
	if e.Getenv("ISARDVDI_DEBUG") != "" {
		o.Debug = func(m string) { e.Notef("%s", sanitize.Clean(m)) }
	}
	// Ctrl-C stops the lookup cleanly: the private copies of the cookie databases are deleted.
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(sigCtx, limit)
	defer cancel()
	tkn, err := browsertoken.Find(ctx, o)
	if err != nil && sigCtx.Err() != nil {
		return "", errLookupInterrupted // Ctrl-C, not the time limit
	}
	return tkn, err
}

// errLookupInterrupted: Ctrl-C during the browser lookup; the command ends with 130.
var errLookupInterrupted = &ExitError{Code: 130}

// exitInterrupted ends the program from a hook (which can't return an error); tests replace it.
var exitInterrupted = func() { os.Exit(130) }

// tokenCreds sends a token copied from the web browser: no sign-in, and a rejection is
// explained as such (api.Portal).
type tokenCreds string

func (t tokenCreds) JWT() (string, error) { return string(t), nil }
func (tokenCreds) Kind() api.Kind         { return api.Portal }
func (tokenCreds) Invalidate()            {}

// apiClientWith is the configured API client with other credentials. quiet: no progress notes.
func apiClientWith(e *Env, creds api.Credentials, quiet bool) (*api.Client, error) {
	var cl api.Client
	if e.HTTP != nil {
		cl = *e.HTTP
	} else {
		c, err := e.Config()
		if err != nil {
			return nil, err
		}
		cl = *api.New(c.URL, creds)
		cl.Note = func(m string) { e.Notef("%s", m) }
	}
	cl.Creds = creds
	if quiet {
		cl.Note = nil
	}
	return &cl, nil
}

// checkPortalToken: tkn is a portal login token (not an API key), still valid, and of user uid
// if given. The error says why not.
func checkPortalToken(tkn, uid string, now time.Time) error {
	p, ok := auth.Payload(tkn)
	if !ok || len(strings.Split(tkn, ".")) != 3 {
		return errors.New("That is not a token (expected a JWT: three parts separated by dots).")
	}
	typ := jsonx.Or(p.Get("type"), "login")
	if typ != "login" || p.Get("session_id") == "api-key" {
		return errors.New("That is not a portal login token (an API key cannot create another API key).")
	}
	if exp, ok := auth.Exp(tkn); !ok || exp <= now.Unix() {
		return errors.New("That token has expired. Copy a fresh cookie value right before pasting.")
	}
	if uid != "" && tokenUserID(tkn) != uid {
		return errors.New("That token belongs to another IsardVDI user than the current API key.")
	}
	return nil
}

// tokenUserID is the token's data.user_id ("" if none).
func tokenUserID(tkn string) string {
	p, ok := auth.Payload(tkn)
	if !ok {
		return ""
	}
	d, ok := p.Get("data").(*jsonx.Object)
	if !ok {
		return ""
	}
	s, _ := d.Get("user_id").(string)
	return s
}

// portalUser names the token's account, for messages: data.name, else data.user_id, else "?".
func portalUser(tkn string) string {
	p, ok := auth.Payload(tkn)
	if !ok {
		return "?"
	}
	var name any = "?"
	if d, ok := p.Get("data").(*jsonx.Object); ok {
		name = jsonx.Or(d.Get("name"), jsonx.Or(d.Get("user_id"), "?"))
	}
	return sanitize.Cell(jsonx.String(name))
}

// readHidden asks on the terminal without echo; tests replace it.
var readHidden = func(prompt string) (string, error) { return tty.ReadLine(prompt, true) }

// readPortalToken is a login token copied from the web portal: from stdin if it isn't a
// terminal, else typed (pasted) at a hidden prompt. It must pass checkPortalToken (any user).
func readPortalToken(e *Env, url string) (string, error) {
	var tkn string
	if e.terminal() {
		e.Notef("In your web browser, logged in to %s: click the 'IsardVDI session' bookmark", url)
		e.Notef("(see the README), or DevTools (F12) → Application (Firefox: Storage) → Cookies →")
		e.Notef("%s and copy the value of the 'isardvdi_session' cookie (or 'authorization').", url)
		tkn, _ = readHidden("Paste it now (input hidden): ") // nothing read: "not a token" below
	} else {
		line, _ := bufio.NewReader(e.In).ReadString('\n')
		tkn = line
	}
	tkn = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, tkn)
	if err := checkPortalToken(tkn, "", e.Now()); err != nil {
		return "", err
	}
	return tkn, nil
}

// errCancelled: the user said no.
var errCancelled = errors.New("Cancelled. Log in to the portal with your own account and retry.")

// tokenFromBrowser is the login token 'apikey create --from-browser' uses: piped in, found in
// the browser (a first key: confirmed by the user), or pasted. uid: the current key's account,
// whose session alone may replace it ("" if there is no key).
func tokenFromBrowser(e *Env, url, uid string) (string, error) {
	if !e.terminal() { // piped in: use exactly that
		tkn, err := readPortalToken(e, url)
		if err != nil {
			return "", err
		}
		return tkn, checkPortalToken(tkn, uid, e.Now())
	}
	tkn, err := browserPortalToken(e, uid, 300*time.Second, false)
	if errors.Is(err, errLookupInterrupted) {
		return "", err
	}
	if err == nil {
		err = checkPortalToken(tkn, uid, e.Now())
		if err != nil {
			e.Notef("%v", err)
		}
	}
	if err == nil {
		e.Notef("Found the portal session of your web browser: %s.", portalUser(tkn))
		if uid == "" { // a first key: make sure the browser isn't logged in as someone else
			ok, err := e.confirm("Create an API key for this account?")
			if err != nil {
				return "", err
			}
			if !ok {
				return "", errCancelled
			}
		}
		return tkn, nil
	}
	switch {
	case errors.Is(err, browsertoken.ErrSeveral):
		e.Notef("Several IsardVDI accounts are logged in in this computer's browsers.")
	case uid != "":
		e.Notef("No open portal session of the current key account found in the browsers of this computer.")
	default:
		e.Notef("No open portal session found in the browsers of this computer.")
	}
	if e.goos() == "windows" {
		e.Notef("(On Windows only Firefox can be read: Chrome and Edge encrypt their cookies for themselves.)")
	}
	if tkn, err = readPortalToken(e, url); err != nil {
		return "", err
	}
	if err := checkPortalToken(tkn, uid, e.Now()); err != nil {
		return "", err
	}
	e.Notef("Token for: %s", portalUser(tkn))
	return tkn, nil
}

// wslAppData is, under WSL, the Windows user's %APPDATA% as a Linux path ("" if unknown), as
// bash's browser_token.py finds it: cmd.exe echoes it (from /mnt/c: cmd.exe refuses a Linux
// working folder), wslpath translates it.
func wslAppData(e *Env) string {
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "cmd.exe", "/d", "/c", "echo %APPDATA%")
	if fi, err := os.Stat("/mnt/c"); err == nil && fi.IsDir() {
		c.Dir = "/mnt/c"
	}
	c.Stdout = &out
	if e.run(c) != nil {
		return ""
	}
	win := strings.TrimSpace(out.String())
	if win == "" || strings.Contains(win, "%") {
		return ""
	}
	out.Reset()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	c = exec.CommandContext(ctx2, "wslpath", "-u", win)
	c.Stdout = &out
	if e.run(c) != nil {
		return ""
	}
	p := strings.TrimSpace(out.String())
	if !strings.HasPrefix(p, "/") {
		return ""
	}
	return p
}
