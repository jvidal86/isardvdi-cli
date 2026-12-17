package sso

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A token shaped like a JWT (the sign-in only checks the shape).
const testJWT = "eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjk5OTk5OTk5OTl9.c2ln"

// fake is a stand-in portal plus a stand-in Microsoft sign-in, on two host names (127.0.0.1 and
// localhost) so that their cookies stay apart, as the real ones do.
type fake struct {
	portal, idp     *httptest.Server
	idpURL          string
	user, password  string
	tiles           bool // Microsoft shows account tiles instead of the e-mail form
	noButton        bool // the portal never draws its sign-in button
	passwordPages   atomic.Int32
	staySignedInYes atomic.Int32
	silentReturns   atomic.Int32
}

func newFake(t *testing.T, f *fake) *fake {
	t.Helper()
	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><html><body>%s</body></html>", body)
	}
	idp := http.NewServeMux()
	idp.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		ret := r.URL.Query().Get("return")
		if c, err := r.Cookie("ms_sso"); err == nil && c.Value == "1" {
			f.silentReturns.Add(1)
			http.Redirect(w, r, ret+"?code=ok", http.StatusFound)
			return
		}
		q := url.QueryEscape(ret)
		if f.tiles {
			page(w, `<div id="tilesHolder"></div><script>
				const d = document.createElement('div');
				d.setAttribute('data-test-id', `+jsString(f.user)+`);
				d.textContent = 'account';
				d.onclick = () => location.href = '/password?return=`+q+`';
				document.getElementById('tilesHolder').appendChild(d);</script>`)
			return
		}
		page(w, `<input name="loginfmt"><input type="submit" id="idSIButton9" value="Next"
			onclick="if (document.querySelector('[name=loginfmt]').value === `+htmlJS(f.user)+`) location.href='/password?return=`+q+`'">`)
	})
	idp.HandleFunc("/password", func(w http.ResponseWriter, r *http.Request) {
		f.passwordPages.Add(1)
		q := url.QueryEscape(r.URL.Query().Get("return"))
		page(w, `<input name="passwd" type="password"><input type="submit" id="idSIButton9" value="Sign in"
			onclick="if (document.querySelector('[name=passwd]').value === `+htmlJS(f.password)+`) location.href='/kmsi?return=`+q+`'">`)
	})
	idp.HandleFunc("/kmsi", func(w http.ResponseWriter, r *http.Request) {
		q := url.QueryEscape(r.URL.Query().Get("return"))
		page(w, `<p>Stay signed in?</p><input type="button" id="idBtn_Back" value="No">
			<input type="submit" id="idSIButton9" value="Yes" onclick="location.href='/yes?return=`+q+`'">`)
	})
	idp.HandleFunc("/yes", func(w http.ResponseWriter, r *http.Request) {
		f.staySignedInYes.Add(1)
		http.SetCookie(w, &http.Cookie{Name: "ms_sso", Value: "1", Path: "/", MaxAge: 3600})
		http.Redirect(w, r, r.URL.Query().Get("return")+"?code=ok", http.StatusFound)
	})
	f.idp = httptest.NewServer(idp)
	t.Cleanup(f.idp.Close)
	f.idpURL = strings.Replace(f.idp.URL, "127.0.0.1", "localhost", 1)

	portal := http.NewServeMux()
	portal.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if f.noButton {
			page(w, `<p>maintenance</p>`)
			return
		}
		// Like the single-page app: the button appears after load, with a typographic apostrophe.
		page(w, `<script>setTimeout(() => {
			const b = document.createElement('button');
			b.textContent = 'Identifica\u2019t';
			b.onclick = () => location.href = '`+f.idpURL+`/authorize?return=' +
				encodeURIComponent(location.origin + '/authentication/callback');
			document.body.appendChild(b);
		}, 300);</script>`)
	})
	portal.HandleFunc("/authentication/callback", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("code") != "ok" {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		// A session cookie: it does not survive the browser, so a second sign-in must go through
		// Microsoft again (and prove that Microsoft's cookie survived).
		http.SetCookie(w, &http.Cookie{Name: "authorization", Value: testJWT, Path: "/", HttpOnly: true})
		http.Redirect(w, r, "/desktops", http.StatusFound)
	})
	portal.HandleFunc("/desktops", func(w http.ResponseWriter, r *http.Request) { page(w, "<p>desktops</p>") })
	f.portal = httptest.NewServer(portal)
	t.Cleanup(f.portal.Close)
	return f
}

func (f *fake) opts(t *testing.T, profile string) Options {
	u, _ := url.Parse(f.idpURL)
	return Options{URL: f.portal.URL, Profile: profile, IdPHost: u.Host, Timeout: 40 * time.Second, Log: testLog{t}}
}

type testLog struct{ t *testing.T }

func (l testLog) Write(p []byte) (int, error) {
	l.t.Log(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

func jsString(s string) string { return jsCall("x", s)[4 : len(jsCall("x", s))-1] } // a JSON string
func htmlJS(s string) string   { return strings.ReplaceAll(jsString(s), `"`, "&quot;") }

func needBrowser(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("drives a real browser")
	}
	if _, err := FindBrowser(); err != nil {
		t.Skip(err)
	}
}

func TestSignInThenSilent(t *testing.T) {
	needBrowser(t)
	f := newFake(t, &fake{user: "ana@example.cat", password: "pw-1"})
	profile := t.TempDir()
	o := f.opts(t, profile)
	o.User, o.Password = f.user, f.password
	jwt, err := Login(context.Background(), o)
	if err != nil || jwt != testJWT {
		t.Fatalf("first sign-in: %q, %v", jwt, err)
	}
	if f.staySignedInYes.Load() != 1 {
		t.Errorf("'Stay signed in' answered %d times, want 1", f.staySignedInYes.Load())
	}
	// Second run, same profile, no account and no password: only Microsoft's saved cookie can
	// make it work, and it is only saved when the browser was closed cleanly.
	o = f.opts(t, profile)
	jwt, err = Login(context.Background(), o)
	if err != nil || jwt != testJWT {
		t.Fatalf("silent sign-in: %q, %v", jwt, err)
	}
	if f.silentReturns.Load() != 1 || f.passwordPages.Load() != 1 {
		t.Errorf("silent returns %d (want 1), password pages %d (want 1)", f.silentReturns.Load(), f.passwordPages.Load())
	}
}

func TestHeadlessNeedsAccount(t *testing.T) {
	needBrowser(t)
	f := newFake(t, &fake{user: "ana@example.cat", password: "pw-1"})
	_, err := Login(context.Background(), f.opts(t, t.TempDir()))
	if !errors.Is(err, ErrInteractive) {
		t.Fatalf("got %v, want ErrInteractive", err)
	}
}

func TestHeadlessNeedsPassword(t *testing.T) {
	needBrowser(t)
	f := newFake(t, &fake{user: "ana@example.cat", password: "pw-1"})
	o := f.opts(t, t.TempDir())
	o.User = f.user
	_, err := Login(context.Background(), o)
	if !errors.Is(err, ErrInteractive) || f.passwordPages.Load() != 1 {
		t.Fatalf("got %v after %d password pages, want ErrInteractive after 1", err, f.passwordPages.Load())
	}
}

func TestAccountTileWithQuotes(t *testing.T) {
	needBrowser(t)
	// A quote and a backslash in the account must not break (or inject into) the selector.
	f := newFake(t, &fake{user: `o"neil\x@example.cat`, password: "pw-2", tiles: true})
	o := f.opts(t, t.TempDir())
	o.User, o.Password = f.user, f.password
	jwt, err := Login(context.Background(), o)
	if err != nil || jwt != testJWT {
		t.Fatalf("got %q, %v", jwt, err)
	}
}

func TestHeadlessTimeout(t *testing.T) {
	needBrowser(t)
	f := newFake(t, &fake{noButton: true})
	o := f.opts(t, t.TempDir())
	o.Timeout = 3 * time.Second
	start := time.Now()
	_, err := Login(context.Background(), o)
	if !errors.Is(err, ErrInteractive) {
		t.Fatalf("got %v, want ErrInteractive", err)
	}
	if d := time.Since(start); d > 10*time.Second { // the timeout covers the whole sign-in
		t.Errorf("took %v", d)
	}
}

func TestCancel(t *testing.T) {
	needBrowser(t)
	f := newFake(t, &fake{noButton: true})
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	_, err := Login(ctx, f.opts(t, t.TempDir()))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want the context's error", err)
	}
}

func TestAtPortal(t *testing.T) {
	base := "https://isard.example.cat"
	for loc, want := range map[string]bool{
		base:                                true,
		base + "/":                          true,
		base + "/desktops":                  true,
		base + "/login":                     false,
		base + "/authentication/callback":   false,
		base + ".evil.com/desktops":         false,
		base + ":4431/desktops":             false,
		"https://other.cat/?u=" + base:      false,
		"https://login.microsoftonline.com": false,
	} {
		if got := atPortal(base, loc); got != want {
			t.Errorf("atPortal(%q) = %v", loc, got)
		}
	}
}

func TestOnHost(t *testing.T) {
	if !onHost("https://LOGIN.microsoftonline.com/common/saml2", MicrosoftHost) {
		t.Error("real host not matched")
	}
	for _, loc := range []string{
		"https://evil.com/login.microsoftonline.com",
		"https://login.microsoftonline.com.evil.com/",
		"https://evil.com/?h=login.microsoftonline.com",
	} {
		if onHost(loc, MicrosoftHost) {
			t.Errorf("%q matched", loc)
		}
	}
}

func TestCSSStringAndJSCall(t *testing.T) {
	if got := cssString(`a"b\c`); got != `"a\"b\\c"` {
		t.Errorf("cssString = %s", got)
	}
	if got := jsCall("f", `x");alert(1);("`); got != `(f)("x\");alert(1);(\"")` {
		t.Errorf("jsCall = %s", got)
	}
}
