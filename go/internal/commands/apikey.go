package commands

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/jvidal86/isardvdi-cli/internal/api"
	"github.com/jvidal86/isardvdi-cli/internal/auth"
	"github.com/jvidal86/isardvdi-cli/internal/config"
	"github.com/jvidal86/isardvdi-cli/internal/jsonx"
	"github.com/jvidal86/isardvdi-cli/internal/sanitize"
	"github.com/jvidal86/isardvdi-cli/internal/secrets"
)

const (
	keyDays   = 90 // default API key lifetime (server maximum: 365)
	renewDays = 30 // renew automatically when the key has less than this left
	warnDays  = 14 // ... and warn when renewing keeps failing

	renewStampName = "renew-attempt" // when renewal was last tried (bash: RENEW_STAMP)
)

const apikeyUsage = "Usage: isardvdi apikey [create [--from-browser] [--days N] | status | print | qr [--window] | revoke | pull [--from [USER@]HOST]]"

// keyRe is the shape of a JWT that may be stored and sent in a header.
var keyRe = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

const (
	noKeyHere      = "No API key on this computer."
	keyringLocked  = "The keyring can't be read now (locked, or no desktop session)."
	createFromHint = "isardvdi apikey create --from-browser"
)

// Apikey manages the API key that replaces SAML sign-ins.
func Apikey(e *Env, args []string) error {
	sub := "status"
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	migrateSecrets(e)
	switch sub {
	case "create":
		return apikeyCreate(e, args)
	case "status":
		return apikeyStatus(e, args)
	case "print":
		return apikeyPrint(e, args)
	case "qr":
		return apikeyQR(e, args)
	case "pull":
		return apikeyPull(e, args)
	case "revoke", "delete":
		if len(args) != 0 {
			return errors.New("Usage: isardvdi apikey revoke")
		}
		return apikeyRevoke(e)
	}
	return errors.New(apikeyUsage)
}

// apikeyLoad is the stored key; a keyring that can't be read is an error, never "no key".
func apikeyLoad(e *Env) (string, error) {
	k, err := e.Store().Load(auth.APIKeyName)
	if errors.Is(err, secrets.ErrKeyring) {
		return "", errors.New(keyringLocked)
	}
	return k, err
}

// apikeyExp is the stored key's expiry (epoch seconds); false if there is no readable key or
// no numeric exp.
func apikeyExp(e *Env) (int64, bool) {
	k, err := e.Store().Load(auth.APIKeyName)
	if err != nil {
		return 0, false
	}
	return auth.Exp(k)
}

// apikeyExpired: the stored key has a numeric exp in the past.
func apikeyExpired(e *Env) bool {
	exp, ok := apikeyExp(e)
	return ok && exp <= e.Now().Unix()
}

// apikeyUserID is the stored key's account ("" if none or unreadable).
func apikeyUserID(e *Env) string {
	k, err := e.Store().Load(auth.APIKeyName)
	if err != nil {
		return ""
	}
	return tokenUserID(k)
}

// fmtEpoch is bash's fmt_epoch for an exp that may be missing.
func fmtEpoch(exp int64, ok bool) string {
	if !ok {
		return "unknown"
	}
	return auth.FormatEpoch(exp)
}

// newAPIKey asks the portal for a new key valid for days. Creating one needs a login token (an
// API key is rejected): the browser's (tokenCreds: no new session) or a SAML sign-in's, which
// logs the browser out. The answer is checked: it is stored and sent with every request.
func newAPIKey(e *Env, creds api.Credentials, days int, quiet bool) (string, error) {
	cl, err := apiClientWith(e, creds, quiet)
	if err != nil {
		return "", err
	}
	resp, err := cl.Call("PUT", "/authentication/api-key", []byte(fmt.Sprintf(`{"expiration_minutes": %d}`, days*24*60)))
	if err != nil {
		return "", err
	}
	var key string
	if v, err := jsonx.Parse(resp); err == nil {
		if o, ok := v.(*jsonx.Object); ok {
			key, _ = o.Get("api_key").(string)
		}
	}
	if key == "" {
		return "", fmt.Errorf("Unexpected response from server: %s", sanitize.Clean(string(resp)))
	}
	if !validAPIKey(key) {
		return "", errors.New("The server's answer is not a valid API key; nothing was stored.")
	}
	return key, nil
}

// validAPIKey: a JWT of an API key (type external, session api-key, numeric exp).
func validAPIKey(key string) bool {
	if !keyRe.MatchString(key) {
		return false
	}
	p, ok := auth.Payload(key)
	if !ok || p.Get("type") != "external" || p.Get("session_id") != "api-key" {
		return false
	}
	_, isNum := p.Get("exp").(interface{ Float64() (float64, error) })
	return isNum
}

// storeAPIKey saves the key and forgets the login token (no longer used).
func storeAPIKey(e *Env, key string) error {
	if err := e.Store().Save(auth.APIKeyName, key); err != nil {
		return err
	}
	e.Store().Clear(auth.TokenName)
	return nil
}

func apikeyCreate(e *Env, args []string) error {
	days, fromBrowser := strconv.Itoa(keyDays), false
	for len(args) > 0 {
		switch args[0] {
		case "--days":
			if len(args) < 2 {
				return errors.New("--days needs a number")
			}
			days, args = args[1], args[2:]
		case "--from-browser":
			fromBrowser, args = true, args[1:]
		default:
			return errors.New("Usage: isardvdi apikey create [--from-browser] [--days N]")
		}
	}
	n, err := strconv.Atoi(days)
	if err != nil || strings.ContainsAny(days, "+-") || n < 1 || n > 365 {
		return errors.New("--days must be 1-365 (the server maximum is one year)")
	}
	c, err := e.Config()
	if err != nil {
		return err
	}
	var key string
	if fromBrowser {
		// Replacing a key: only a session of the same account will do.
		tkn, err := tokenFromBrowser(e, c.URL, apikeyUserID(e))
		if err != nil {
			return err
		}
		if key, err = newAPIKey(e, tokenCreds(tkn), n, false); err != nil {
			return err
		}
	} else {
		a := &auth.Auth{Store: e.Store(), Getenv: e.Getenv, Now: e.Now, ForceLoginToken: true,
			SignIn: func() (string, error) { return e.silentSignIn(c) }}
		if key, err = newAPIKey(e, a, n, false); err != nil {
			return err
		}
	}
	if err := storeAPIKey(e, key); err != nil {
		return err
	}
	exp, ok := auth.Exp(key)
	fmt.Fprintf(e.Out, "API key saved in %s; valid until %s.\n", e.Store().Where(auth.APIKeyName), fmtEpoch(exp, ok))
	fmt.Fprintf(e.Out, "The CLI no longer signs in, so it won't log your browser out. In its last\n")
	fmt.Fprintf(e.Out, "%d days it renews itself whenever the portal is open in your browser.\n", renewDays)
	fmt.Fprintf(e.Out, "The portal keeps one key per account: any older key, on your other devices too, no longer\n")
	fmt.Fprintf(e.Out, "works. Give them this one: 'isardvdi apikey pull' on the other computer, 'isardvdi apikey qr'\n")
	fmt.Fprintf(e.Out, "for the phone app. Don't create a key there: that would stop this one.\n")
	return nil
}

func apikeyStatus(e *Env, args []string) error {
	if len(args) != 0 {
		return errors.New("Usage: isardvdi apikey status")
	}
	if _, err := e.Config(); err != nil {
		return err
	}
	if !e.Store().Exists(auth.APIKeyName) {
		fmt.Fprintln(e.Out, "No API key: using SAML login sessions (each one logs your browser out).")
		fmt.Fprintln(e.Out, "Create one with: "+createFromHint)
		return nil
	}
	exp, ok := apikeyExp(e)
	fmt.Fprintf(e.Out, "Local key:  in %s, expires %s\n", e.Store().Where(auth.APIKeyName), fmtEpoch(exp, ok))
	cl, err := e.API()
	if err != nil {
		return err
	}
	body, err := cl.Call("GET", "/api/v4/item/user/get-api-key", nil)
	if err != nil {
		return err
	}
	v, _ := jsonx.Parse(body)
	o, _ := v.(*jsonx.Object)
	if o != nil && o.Get("exists") == true {
		sexp, sok := int64(0), false
		if n, isNum := o.Get("expires").(interface{ Float64() (float64, error) }); isNum {
			if f, err := n.Float64(); err == nil && f >= 0 && f < 1e12 {
				sexp, sok = int64(f), true
			}
		}
		fmt.Fprintf(e.Out, "Server key: expires %s\n", fmtEpoch(sexp, sok))
	} else {
		fmt.Fprintln(e.Out, "Server key: none on record")
	}
	return nil
}

// stdoutTerminal: stdout is a terminal (tests replace it).
var stdoutTerminal = func(e *Env) bool {
	f, ok := e.Out.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// apikeyPrint writes the key to stdout, for scripts that call the API themselves (and for
// 'apikey pull' on the other computer), never onto a terminal.
func apikeyPrint(e *Env, args []string) error {
	if len(args) != 0 {
		return errors.New("Usage: isardvdi apikey print")
	}
	if !e.Store().Exists(auth.APIKeyName) {
		return errors.New(noKeyHere)
	}
	if stdoutTerminal(e) {
		return errors.New("Refusing to print the key on the terminal; use it as $(isardvdi apikey print).")
	}
	k, err := apikeyLoad(e)
	if err != nil {
		return err
	}
	_, err = fmt.Fprint(e.Out, k)
	return err
}

// apikeyRevoke deletes the local key and, while it still works, the server's record of it. A
// failed server call (printed) never keeps the local key.
func apikeyRevoke(e *Env) error {
	if !e.Store().Exists(auth.APIKeyName) {
		return errors.New(noKeyHere)
	}
	server := "ok"
	if apikeyExpired(e) {
		server = "expired" // the server's record has expired too, and the key can't authenticate
	} else if cl, err := e.API(); err != nil {
		e.Notef("%v", err)
		server = "failed"
	} else if _, err := cl.Call("DELETE", "/api/v4/item/user/expire-api-key", nil); err != nil {
		e.Notef("%v", err)
		server = "failed"
	}
	e.Store().Clear(auth.APIKeyName)
	switch server {
	case "ok":
		fmt.Fprintln(e.Out, "Deleted the API key and the server's record of it. Back to SAML login sessions.")
		fmt.Fprintln(e.Out, "The portal checks keys against that record, so copies of this key (other")
		fmt.Fprintln(e.Out, "computers, the phone app) stop working too.")
	case "expired":
		fmt.Fprintln(e.Out, "Deleted the expired API key. Back to SAML login sessions.")
	default:
		fmt.Fprintln(e.Out, "Deleted the API key, but the server's record could not be removed (see above).")
		fmt.Fprintln(e.Out, "Copies of the key (other computers, the phone app) keep working until it expires,")
		fmt.Fprintln(e.Out, "or until a new key is made: '"+createFromHint+"' replaces it.")
	}
	return nil
}

// apikeyPull copies the other computer's key here over the SSH link of 'web link'. IsardVDI
// keeps one key per account, so a key created here would stop the other's.
func apikeyPull(e *Env, args []string) error {
	from := ""
	for len(args) > 0 {
		if args[0] == "--from" {
			if len(args) < 2 {
				return errors.New("--from needs [USER@]HOST")
			}
			from, args = args[1], args[2:]
			continue
		}
		return errors.New("Usage: isardvdi apikey pull [--from [USER@]HOST]")
	}
	if _, err := e.Config(); err != nil {
		return err
	}
	peer, err := webPeer(e, from)
	if err != nil {
		return err
	}
	if peer == "" {
		return errors.New("No other computer yet. Once: isardvdi web link [USER@]HOST [--cloudflare]")
	}
	if _, err := sshProgram(e); err != nil {
		return err
	}
	out, err := peerOutput(e, peer, "apikey print")
	if err != nil {
		return fmt.Errorf("Couldn't get the API key from %s (see above).", peer)
	}
	key := strings.Join(strings.Fields(out), "")
	if !keyRe.MatchString(key) {
		return fmt.Errorf("What %s sent isn't an IsardVDI API key; nothing was changed.", peer)
	}
	p, ok := auth.Payload(key)
	if !ok || p.Get("session_id") != "api-key" {
		return fmt.Errorf("What %s sent isn't an IsardVDI API key; nothing was changed.", peer)
	}
	exp, ok := auth.Exp(key)
	if !ok || exp <= e.Now().Unix() {
		return fmt.Errorf("The API key on %s has expired; nothing was changed.", peer)
	}
	if mine := apikeyUserID(e); mine != "" && tokenUserID(key) != mine {
		return fmt.Errorf("The API key on %s belongs to another IsardVDI account than this computer's; nothing was changed.", peer)
	}
	if err := storeAPIKey(e, key); err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "API key copied from %s, in %s. Valid until %s.\n", peer, e.Store().Where(auth.APIKeyName), auth.FormatEpoch(exp))
	return nil
}

// ---- Hooks: before most commands (bash: migrate_secrets, apikey_auto_renew,
// apikey_expiry_warning). They never stop the command.

// isVPNStatus: 'vpn status' runs without these hooks (the tray asks it each time its menu opens).
func isVPNStatus(name string, args []string) bool {
	return name == "vpn" && len(args) > 0 && args[0] == "status"
}

// migrateSecrets moves an API key or token kept in a file (an older version, or a keyring that
// wasn't there then) into the system keyring, when there is one now.
func migrateSecrets(e *Env) {
	s := e.Store()
	if s.Keyring == nil || s.FilesOnly {
		return
	}
	for _, name := range []string{auth.APIKeyName, auth.TokenName} {
		file := filepath.Join(s.Dir, name)
		if _, err := os.Stat(file + ".in-keyring"); err == nil {
			continue
		}
		b, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		if s.Save(name, string(b)) == nil && s.Where(name) == "the system keyring" {
			e.Notef("Moved %s into the system keyring.", file)
		}
	}
}

// apikeyAutoRenew: in the key's last renewDays days, renew it with the portal session of this
// computer's browser: no sign-in, so the browser stays logged in. Tried at most once an hour,
// quietly: it only works while the portal is open in a browser.
func apikeyAutoRenew(e *Env, name string, args []string) {
	if isVPNStatus(name, args) || !e.Store().Exists(auth.APIKeyName) {
		return
	}
	now := e.Now()
	exp, ok := apikeyExp(e)
	if !ok || exp-now.Unix() >= renewDays*86400 {
		return
	}
	stamp := filepath.Join(e.Dir, renewStampName)
	if fi, err := os.Stat(stamp); err == nil && now.Sub(fi.ModTime()) < time.Hour {
		return
	}
	if config.WriteFile(stamp, nil) != nil {
		return
	}
	os.Chtimes(stamp, now, now) // the clock the check above uses
	if _, err := e.Config(); err != nil {
		return
	}
	uid := apikeyUserID(e)
	if uid == "" {
		return
	}
	tkn, err := browserPortalToken(e, uid, 30*time.Second, false)
	if errors.Is(err, errLookupInterrupted) {
		exitInterrupted() // Ctrl-C was meant for the command too: don't run it
		return
	}
	if err != nil || checkPortalToken(tkn, uid, now) != nil {
		return // another account's session is never even sent to the server
	}
	key, err := newAPIKey(e, tokenCreds(tkn), keyDays, true)
	if err != nil {
		return
	}
	if err := storeAPIKey(e, key); err != nil {
		// The portal has already replaced the old key: say so, or every command fails unexplained.
		e.Notef("Renewed the API key, but could not save it (%v): the old one no longer works.\nRun: isardvdi apikey create --from-browser", err)
		return
	}
	nexp, nok := auth.Exp(key)
	e.Notef("Renewed the API key from your browser's portal session; valid until %s.", fmtEpoch(nexp, nok))
}

// apikeyExpiryWarning is shown only when automatic renewal keeps failing (an expired key is
// reported when it is used).
func apikeyExpiryWarning(e *Env, name string, args []string) {
	if isVPNStatus(name, args) || !e.Store().Exists(auth.APIKeyName) {
		return
	}
	exp, ok := apikeyExp(e)
	now := e.Now().Unix()
	if ok && exp > now && exp-now < warnDays*86400 {
		e.Notef("Note: the API key expires on %s. It renews itself while the portal is", auth.FormatEpoch(exp))
		e.Notef("open in your web browser; or run: %s", createFromHint)
	}
}

func init() {
	register(Spec{Name: "apikey", Aliases: []string{"api-key"}, Order: HelpOrder("apikey"), Run: Apikey, NoHooks: true,
		Help: `apikey create [--from-browser] [--days N]
    Create an API key (default 90 days, max 365) and use it instead of SAML logins.
    IsardVDI allows one login session per user, so every CLI login logs your web browser
    out; an API key doesn't. --from-browser: use the portal session of this computer's
    web browser (open the portal first) instead of signing in, so the browser stays
    logged in; if none is found, paste the session cookie. On Windows only Firefox's
    session can be read (Chrome and Edge encrypt their cookies for themselves). In its
    last 30 days the key renews itself the same way whenever the portal is open.
apikey status
    Show the local key's and the server's key expiry.
apikey print
    Write the key to stdout, for scripts that call the API themselves:
    ISARD_KEY=$(isardvdi apikey print)
apikey qr [--window]
    Show the key as a QR code for the mIsardVDI phone app (Scan QR code), on the
    terminal, wiped when you press Enter. Linux: in a window if the terminal is too
    small (or --window). Anyone who sees it has the key.
apikey revoke
    Delete the local key and the server's record of it.
apikey pull [--from [USER@]HOST]
    Copy the other computer's API key here, over the SSH link of 'web link' (IsardVDI
    keeps one key per account: a key created here would stop the other computer's).
    The other computer must be a Linux one.`})
	registerHook(0, func(e *Env, name string, args []string) { migrateSecrets(e) })
	registerHook(10, apikeyAutoRenew)
	registerHook(20, apikeyExpiryWarning)
}
