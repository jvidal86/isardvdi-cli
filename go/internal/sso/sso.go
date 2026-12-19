// Package sso signs in to IsardVDI through its SAML (Microsoft Entra) login page and returns the
// API token (a JWT). It drives a browser that is already installed (Edge, Chrome or Chromium)
// through the DevTools protocol, the way ../lib/sso_login.py drives Playwright's Chromium.
//
// A persistent browser profile keeps Microsoft's single sign-on, so after one interactive
// sign-in a headless one needs no password. No password is ever stored: Options.Password (from
// ISARDVDI_PASSWORD) only fills the form during the current run.
package sso

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/jvidal86/isardvdi-cli/internal/config"
	"io"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"

	"github.com/jvidal86/isardvdi-cli/internal/fsperm"
)

// MicrosoftHost is where IsardVDI's SAML login sends the user.
const MicrosoftHost = "login.microsoftonline.com"

// What can go wrong. The caller decides what to do next (sso_login.py's exit codes 4, 2, 3).
var (
	// ErrInteractive: a headless sign-in can't finish (Microsoft asks for the account or the
	// password, or it didn't finish in time). Retry with Visible.
	ErrInteractive = errors.New("an interactive sign-in is needed")
	ErrTimeout     = errors.New("timed out waiting for the sign-in to finish")
	ErrClosed      = errors.New("the browser was closed or failed")
)

// Options for one sign-in.
type Options struct {
	URL      string        // the portal, https://host (no trailing slash needed)
	Profile  string        // browser profile folder; it holds the Microsoft sign-in
	User     string        // corporate account, to pick or fill at Microsoft; may be empty
	Password string        // fills the password form for this run only; may be empty
	Visible  bool          // show the browser (interactive sign-in)
	Timeout  time.Duration // 0: 90 s headless, 10 min visible
	Browser  string        // browser executable; empty: FindBrowser()
	Log      io.Writer     // progress notes for the user; nil: none
	Debug    string        // ISARDVDI_DEBUG: log every page and save a screenshot to this file

	// For tests: the identity provider's host (default MicrosoftHost) and extra browser flags.
	IdPHost    string
	extraFlags []chromedp.ExecAllocatorOption
}

var jwtRe = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$`)

// Login signs in and returns the portal's API token.
func Login(ctx context.Context, o Options) (string, error) {
	base := strings.TrimRight(o.URL, "/")
	timeout := o.Timeout
	if timeout == 0 {
		timeout = 90 * time.Second
		if o.Visible {
			timeout = 10 * time.Minute
		}
	}
	idp := o.IdPHost
	if idp == "" {
		idp = MicrosoftHost
	}
	exe := o.Browser
	if exe == "" {
		var err error
		if exe, err = FindBrowser(); err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(o.Profile, 0o700); err != nil {
		return "", err
	}
	if _, err := fsperm.Private(o.Profile); err != nil { // mode only applies on creation
		return "", err
	}
	logf := func(format string, a ...any) {
		if o.Log != nil {
			fmt.Fprintf(o.Log, format+"\n", a...)
		}
	}

	opts := []chromedp.ExecAllocatorOption{
		chromedp.ExecPath(exe),
		chromedp.UserDataDir(o.Profile),
		chromedp.NoFirstRun,
		chromedp.NoDefaultBrowserCheck,
		chromedp.WindowSize(1100, 800),
		chromedp.Flag("disable-sync", true),
	}
	if o.Visible {
		opts = append(opts, chromedp.VisibleWindow) // on Linux: a clear error when there is no display
	} else {
		opts = append(opts, chromedp.Headless)
	}
	opts = append(opts, o.extraFlags...)
	allocCtx, cancelAlloc := chromedp.NewExecAllocator(ctx, opts...)
	defer cancelAlloc()
	quiet := func(string, ...any) {}
	browserCtx, _ := chromedp.NewContext(allocCtx, chromedp.WithErrorf(quiet), chromedp.WithLogf(quiet))
	// Close the browser cleanly, or it doesn't write Microsoft's cookies to the profile: cancel
	// THIS context first (never a derived one), and let Cancel wait for the browser to exit.
	defer chromedp.Cancel(browserCtx)

	// The first Run starts the browser and ties its life to browserCtx. It must not carry a
	// timeout: when a timeout context starts the browser, the timeout kills it.
	if err := chromedp.Do(browserCtx); err != nil {
		return "", fmt.Errorf("could not start the browser %s: %w", exe, err)
	}
	b := browserCtx
	closed := func() error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if o.Visible {
			return ErrClosed
		}
		return ErrInteractive
	}

	deadline := time.Now().Add(timeout) // for the whole sign-in, page load included
	if _, err := within(b, min(60*time.Second, time.Until(deadline)), chromedp.Navigate(base+"/login")); err != nil {
		logf("Could not open %s/login: %v", base, err)
		return "", closed()
	}
	// The single-page app draws the button after load. Not there: already past the login page
	// (an existing session) or the layout changed; the loop below decides.
	for end := time.Now().Add(min(20*time.Second, time.Until(deadline))); time.Now().Before(end); {
		if ok, err := within(b, 5*time.Second, chromedp.Evaluate[bool](clickLoginButton)); err == nil && ok {
			break
		}
		if sleep(ctx, 250*time.Millisecond) != nil {
			return "", ctx.Err()
		}
	}
	if o.Visible {
		logf("Browser opened: sign in with your corporate account" +
			" (accept 'Stay signed in' so later logins are silent).")
	}

	visible := func(sel string) bool {
		ok, err := within(b, 5*time.Second, chromedp.Evaluate[bool](jsCall(jsVisible, sel)))
		return err == nil && ok
	}
	fill := func(sel, value string) {
		within(b, 5*time.Second, chromedp.Evaluate[bool](jsCall(jsFill, sel, value)))
	}
	click := func(sel string) {
		within(b, 5*time.Second, chromedp.Evaluate[bool](jsCall(jsClick, sel)))
	}

	done := map[string]bool{}
	last, failures := "", 0
	for time.Now().Before(deadline) {
		if sleep(ctx, time.Second) != nil {
			return "", ctx.Err()
		}
		loc, err := within(b, 5*time.Second, chromedp.Location())
		if err != nil {
			// A page between two navigations can fail once; a closed window fails every time.
			if failures++; failures >= 3 {
				logf("Browser closed or failed.")
				return "", closed()
			}
			continue
		}
		failures = 0
		if o.Debug != "" && loc != last {
			last = loc
			logf("page: %s", stripQuery(loc))
			if shot, err := within(b, 10*time.Second, chromedp.CaptureScreenshot()); err == nil {
				config.WriteFile(o.Debug, shot) // private, atomic, never through a planted link
			}
		}
		switch {
		case onHost(loc, idp):
			tile := `[data-test-id=` + cssString(o.User) + `]`
			switch {
			case o.User != "" && !done["tile"] && visible(tile):
				click(tile)
				done["tile"] = true
			case o.User != "" && !done["mail"] && visible(`input[name="loginfmt"]`):
				fill(`input[name="loginfmt"]`, o.User)
				click("#idSIButton9")
				done["mail"] = true
			case o.Password != "" && !done["pw"] && visible(`input[name="passwd"]`):
				fill(`input[name="passwd"]`, o.Password)
				click("#idSIButton9")
				done["pw"] = true
			case !o.Visible && o.User == "" && (visible(`input[name="loginfmt"]`) || visible("#tilesHolder")):
				logf("Microsoft asks which account to use: sign in interactively.")
				return "", ErrInteractive
			case !o.Visible && visible(`input[name="passwd"]`):
				logf("Microsoft asks for the password: run `isardvdi login` for an interactive sign-in.")
				return "", ErrInteractive
			case !done["kmsi"] && visible("#idBtn_Back"):
				// "Stay signed in?" (localised, so recognised by its No button): answer Yes, which
				// keeps Microsoft's sign-in for silent refreshes.
				click("#idSIButton9")
				done["kmsi"] = true
			}
		case atPortal(base, loc):
			c, cancel := context.WithTimeout(b, 5*time.Second)
			res, err := chromedp.Call(c, network.GetCookies, network.GetCookiesParams{URLs: []string{base}})
			cancel()
			if err != nil {
				continue
			}
			for _, c := range res.Cookies {
				if c.Name == "authorization" && jwtRe.MatchString(c.Value) {
					return c.Value, nil
				}
			}
		}
	}
	logf("Timed out waiting for the sign-in to finish.")
	if o.Visible {
		return "", ErrTimeout
	}
	return "", ErrInteractive
}

// within runs one step with its own deadline. The browser, started earlier on b, outlives it.
func within[T any](b context.Context, d time.Duration, a chromedp.Action[T]) (T, error) {
	c, cancel := context.WithTimeout(b, d)
	defer cancel()
	return chromedp.Run(c, a)
}

// atPortal: the browser is on the portal, past its login pages (where the token cookie is set).
func atPortal(base, loc string) bool {
	rest, ok := strings.CutPrefix(loc, base)
	if !ok || (rest != "" && rest[0] != '/' && rest[0] != '?' && rest[0] != '#') {
		return false // https://host.evil or https://host:4431 is not https://host
	}
	return !strings.Contains(rest, "/login") && !strings.Contains(rest, "/authentication")
}

// onHost: loc is a page on host (host[:port], compared without case).
func onHost(loc, host string) bool {
	u, err := url.Parse(loc)
	return err == nil && strings.EqualFold(u.Host, host)
}

func stripQuery(loc string) string {
	if i := strings.IndexAny(loc, "?#"); i >= 0 {
		return loc[:i]
	}
	return loc
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// cssString quotes s as a CSS string (for an attribute selector).
func cssString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, "\\%x ", r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// jsCall is "(fn)(args...)" with every argument passed as a JSON value, never as code.
func jsCall(fn string, args ...string) string {
	enc := make([]string, len(args))
	for i, a := range args {
		j, _ := json.Marshal(a)
		enc[i] = string(j)
	}
	return "(" + fn + ")(" + strings.Join(enc, ",") + ")"
}

// Like Playwright's is_visible: the element has a box and isn't visibility:hidden.
const jsVisible = `function (sel) {
	const e = document.querySelector(sel);
	return !!e && e.getClientRects().length > 0 && getComputedStyle(e).visibility !== 'hidden';
}`

// Sets the value the way typing does, so the page's scripts (Knockout, React) see it.
const jsFill = `function (sel, v) {
	const e = document.querySelector(sel);
	if (!e) return false;
	e.focus();
	Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(e, v);
	e.dispatchEvent(new Event('input', {bubbles: true}));
	e.dispatchEvent(new Event('change', {bubbles: true}));
	return true;
}`

const jsClick = `function (sel) {
	const e = document.querySelector(sel);
	if (!e) return false;
	e.click();
	return true;
}`

// The portal's "Identifica't" button (Catalan "Sign in"), matched like Playwright's
// get_by_role("button", name=...): a button whose text contains it, case and apostrophe style
// ignored.
const clickLoginButton = `(() => {
	const norm = s => (s || '').replace(/[\u2018\u2019\u02bc]/g, "'").replace(/\s+/g, ' ').trim().toLowerCase();
	for (const b of document.querySelectorAll('button, [role="button"]')) {
		const name = norm(b.getAttribute('aria-label') || b.innerText || b.textContent);
		if (name.includes("identifica't") && b.getClientRects().length > 0) {
			b.click();
			return true;
		}
	}
	return false;
})()`
