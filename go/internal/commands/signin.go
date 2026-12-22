package commands

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/jvidal86/isardvdi-cli/internal/api"
	"github.com/jvidal86/isardvdi-cli/internal/auth"
	"github.com/jvidal86/isardvdi-cli/internal/config"
	"github.com/jvidal86/isardvdi-cli/internal/sso"
	"github.com/jvidal86/isardvdi-cli/internal/validate"
)

// DefaultURL is the Catalan education portal.
const DefaultURL = "https://elmeuescriptori.gestioeducativa.gencat.cat"

// ProfileDir is the browser profile that keeps the Microsoft sign-in. It is not the bash
// version's "browser-profile": that one belongs to Playwright's Chromium, and a profile opened
// by a newer browser can't be opened by an older one again.
func ProfileDir(dir string) string { return filepath.Join(dir, "sso-profile") }

func (e *Env) ssoOptions(c *config.Config, visible bool) sso.Options {
	return sso.Options{
		URL:      c.URL,
		Profile:  ProfileDir(e.Dir),
		User:     c.Username,
		Password: e.Getenv("ISARDVDI_PASSWORD"),
		Visible:  visible,
		Log:      e.Err,
		Debug:    debugShot(e),
	}
}

// portalInMaintenance asks the portal at url (a seam for the tests).
var portalInMaintenance = func(url string) bool { return api.New(url, nil).InMaintenance() }

// signIn runs one sign-in; Ctrl-C closes the browser cleanly instead of killing it. During
// maintenance no sign-in can work: it says so (exit 75) instead of opening a browser.
func (e *Env) signIn(c *config.Config, visible bool) (string, error) {
	if portalInMaintenance(c.URL) {
		return "", &api.HTTPError{Maintenance: true}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	login := e.SSO
	if login == nil {
		login = sso.Login
	}
	return login(ctx, e.ssoOptions(c, visible))
}

// interactiveSignIn opens the browser for the user to sign in.
func (e *Env) interactiveSignIn(c *config.Config) (string, error) {
	jwt, err := e.signIn(c, true)
	switch {
	case err == nil:
		return jwt, nil
	case errors.Is(err, sso.ErrTimeout), errors.Is(err, sso.ErrClosed), errors.Is(err, context.Canceled):
		return "", errors.New("Sign-in not finished.")
	}
	if isMaintenance(err) {
		return "", err
	}
	return "", fmt.Errorf("Sign-in failed: %v", err)
}

// silentSignIn is the sign-in that API calls use when the login token has expired: headless
// through the saved Microsoft sign-in, and a visible browser only when someone is at the
// terminal to use it.
func (e *Env) silentSignIn(c *config.Config) (string, error) {
	jwt, err := e.signIn(c, false)
	if errors.Is(err, sso.ErrInteractive) {
		jwt, err = e.signIn(c, false) // a stale profile lock or redirect can fail once
	}
	switch {
	case err == nil:
		return jwt, nil
	case isMaintenance(err):
		return "", err
	case !errors.Is(err, sso.ErrInteractive):
		return "", fmt.Errorf("Login failed: %v", err)
	case e.terminal():
		e.Notef("Silent sign-in not possible; opening the browser...")
		return e.interactiveSignIn(c)
	case e.Store().Exists(auth.APIKeyName):
		return "", errors.New("Microsoft wants an interactive sign-in. Use instead: isardvdi apikey create --from-browser")
	}
	return "", errors.New("Sign-in expired. Run: isardvdi login")
}

func isMaintenance(err error) bool {
	var he *api.HTTPError
	return errors.As(err, &he) && he.Maintenance
}

func (e *Env) terminal() bool { return e.Terminal != nil && e.Terminal() }

const apiKeyInUse = "The CLI uses an API key, so no sign-in is needed (it would only log\n" +
	"your web browser out). See: isardvdi apikey status. To go back to sign-ins: isardvdi apikey revoke"

// Login signs in again in a visible browser (when the silent refresh stopped working).
func Login(e *Env, args []string) error {
	if len(args) != 0 {
		return errors.New("Usage: isardvdi login")
	}
	c, err := e.Config()
	if err != nil {
		return err
	}
	if e.Store().Exists(auth.APIKeyName) {
		return errors.New(apiKeyInUse)
	}
	e.Store().Clear(auth.TokenName)
	jwt, err := e.interactiveSignIn(c)
	if err != nil {
		return err
	}
	if err := e.Store().Save(auth.TokenName, jwt); err != nil {
		return err
	}
	fmt.Fprintln(e.Out, "Logged in.")
	return nil
}

// Init asks for the settings, saves them and signs in.
func Init(e *Env, args []string) error {
	if len(args) != 0 {
		return errors.New("Usage: isardvdi init")
	}
	in := bufio.NewReader(e.In)
	ask := func(prompt, def string) (string, error) {
		fmt.Fprint(e.Err, prompt)
		line, err := in.ReadString('\n')
		if err != nil && !(errors.Is(err, io.EOF) && line != "") {
			if errors.Is(err, io.EOF) {
				fmt.Fprintln(e.Err)
				return def, nil // no input: the default, as bash's read does
			}
			return "", err
		}
		if v := strings.TrimSpace(line); v != "" {
			return v, nil
		}
		return def, nil
	}
	url, err := ask("IsardVDI URL ["+DefaultURL+"]: ", DefaultURL)
	if err != nil {
		return err
	}
	user, err := ask("Corporate account (email, used to pick it at Microsoft) []: ", "")
	if err != nil {
		return err
	}
	sshUser, err := ask("Default SSH user on desktops [isard]: ", "isard")
	if err != nil {
		return err
	}
	url = strings.TrimRight(url, "/")
	if !validate.URL(url) {
		return errors.New("The URL must look like https://host (no path): tokens are only sent over HTTPS.")
	}
	c := &config.Config{URL: url, Username: user, SSHUser: sshUser}
	if err := config.Save(e.Dir, c); err != nil {
		return err
	}
	e.cfg = c
	file := config.File(e.Dir)
	if e.Store().Exists(auth.APIKeyName) {
		// A sign-in would log the web browser out, and the API key is used instead anyway.
		fmt.Fprintf(e.Out, "OK. Config saved to %s. Using the existing API key (no sign-in needed).\n", file)
		return nil
	}
	fmt.Fprintln(e.Out, "A browser window will open: sign in with your corporate account.")
	fmt.Fprintln(e.Out, "Accept 'Stay signed in' so later logins are silent. Do not close the window.")
	e.Store().Clear(auth.TokenName)
	jwt, err := e.interactiveSignIn(c)
	if err != nil {
		return fmt.Errorf("%w\nLogin failed; config kept at %s, retry with: isardvdi login", err, file)
	}
	if err := e.Store().Save(auth.TokenName, jwt); err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "OK. Config saved to %s (no password is stored).\n", file)
	return nil
}

func init() {
	register(Spec{Name: "init", Order: HelpOrder("init"), Run: Init, NoHooks: true,
		Help: `init
    Interactive setup: URL, corporate account, default SSH user. Opens a browser for the
    SAML (Microsoft) sign-in. No password is stored.`})
	register(Spec{Name: "login", Order: HelpOrder("login"), Run: Login, NoHooks: true,
		Help: `login
    Interactive browser sign-in (when the silent refresh stops working, e.g. Microsoft asks
    for the password). Refused while an API key is in use.`})
}

// debugShot: with ISARDVDI_DEBUG set, the sign-in saves a screenshot of each page here (it may
// show the account): in the private settings folder, never at a path taken from the variable.
func debugShot(e *Env) string {
	if e.Getenv("ISARDVDI_DEBUG") == "" {
		return ""
	}
	return filepath.Join(e.Dir, ssoDebugName)
}

const ssoDebugName = "sso-debug.png"
