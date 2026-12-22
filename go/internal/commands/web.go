package commands

// The portal's web session (bash: cmd_web and its helpers). 'web keepalive' renews the session
// of this computer's browser (the tray runs it every few minutes and reads its exit status).
// 'web pull' / 'web push' share ONE session between the teacher's two computers: IsardVDI keeps
// one session per user, so signing in on the second computer would log the first one out. The
// laptop reaches the PC by SSH (peer.go), so it does the talking; the browser extension
// (web_extension.go) installs the session; nothing is stored anywhere else but the session a
// 'web push' sends (<config>/web-session, private).

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"golang.org/x/term"

	"github.com/jvidal86/isardvdi-cli/internal/api"
	"github.com/jvidal86/isardvdi-cli/internal/auth"
	"github.com/jvidal86/isardvdi-cli/internal/config"
	"github.com/jvidal86/isardvdi-cli/internal/jsonx"
	"github.com/jvidal86/isardvdi-cli/internal/sanitize"
)

const webUsage = `Usage: isardvdi web keepalive
       isardvdi web pull [--from [USER@]HOST] [--print]
       isardvdi web push [--to [USER@]HOST]
       isardvdi web extension [DIR]
       isardvdi web link [USER@]HOST [--cloudflare]`

// Exit statuses of 'web keepalive' (and of the steps that renew a session). The tray
// (isardvdi-tray, CliWebSessionKeeper) maps them: keep them.
const (
	exitNoBrowserSession = 3  // no portal session in this computer's browsers
	exitSessionEnded     = 4  // the session has ended: sign in again in the browser
	exitNoAnswer         = 75 // no answer or a server error: try again later
)

// Web: web keepalive | pull | push | extension | link, and the internal token / receive (what
// pull and push run on the other computer over SSH) and clipboard-clear (Windows).
func Web(e *Env, args []string) error {
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "keepalive":
		return webKeepalive(e, args)
	case "pull":
		return webPull(e, args)
	case "push":
		return webPush(e, args)
	case "extension":
		return webExtension(e, args)
	case "link":
		return webLink(e, args)
	case "token": // internal: what 'web pull' runs here over SSH
		return webToken(e, args)
	case "receive": // internal: what 'web push' runs here over SSH
		return webReceive(e, args)
	case "clipboard-clear": // internal: started by 'web pull' on Windows
		return webClipboardClear(e, args)
	}
	return errors.New(webUsage)
}

// noSpace drops every whitespace character (a pasted or piped token).
func noSpace(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
}

// webBrowserToken is the session of this computer's browser, of the API key's account (else the
// only one logged in), expired or not (the portal can still renew it). None: exit 3.
func webBrowserToken(e *Env) (string, error) {
	c, err := e.Config()
	if err != nil {
		return "", err
	}
	tkn, err := browserPortalToken(e, apikeyUserID(e), 60*time.Second, true)
	if errors.Is(err, errLookupInterrupted) {
		return "", err
	}
	if err != nil || tkn == "" {
		if err != nil && e.Getenv("ISARDVDI_DEBUG") != "" {
			e.Notef("%s", sanitize.Clean(err.Error()))
		}
		msg := fmt.Sprintf("No portal session in this computer's browsers: sign in to %s in your browser.", c.URL)
		if e.goos() == "windows" {
			msg += "\n(On Windows only Firefox's session can be read: Chrome and Edge encrypt their cookies for themselves.)"
		}
		return "", &ExitError{Code: exitNoBrowserSession, Msg: msg}
	}
	return tkn, nil
}

// webRenew renews tkn's session on the server and returns the new token (same session, valid
// for the portal's token time; "" if the answer has none). Exit 4 if the session has ended, 75
// no answer or a server error, 1 anything else. Not through api.Client.Call: a rejected
// browser token must become exit 4, and nothing is retried. Its HTTP client still refuses
// redirects and trusts ISARDVDI_CA_FILE.
func webRenew(e *Env, tkn string) (string, error) {
	c, err := e.Config()
	if err != nil {
		return "", err
	}
	if !keyRe.MatchString(tkn) { // it goes into a header
		return "", errors.New("That is not an IsardVDI session (not a token).")
	}
	cl, err := apiClientWith(e, tokenCreds(tkn), true)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(cl.BaseURL, "https://") {
		return "", errors.New("The server URL must be https")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", cl.BaseURL+"/authentication/renew", strings.NewReader("{}"))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+tkn)
	req.Header.Set("Content-Type", "application/json")
	status, body := 0, []byte(nil)
	if resp, err := cl.HTTP.Do(req); err == nil {
		body, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if err == nil {
			status = resp.StatusCode
		}
	}
	switch {
	case status == 200:
	case api.MaintenanceStatus(status) && cl.InMaintenance():
		return "", &ExitError{Code: exitNoAnswer, Msg: api.MaintenanceMsg}
	case status == 401 || status == 403:
		msg := fmt.Sprintf("The web session has ended (its maximum time, or nothing renewed it in time): sign in\nagain to %s in your browser.", c.URL)
		// The browser saves its cookies a little later: right after a sign-in, the one on
		// disk can still be the old session's.
		if exp, ok := auth.Exp(tkn); ok && exp < e.Now().Unix() {
			msg += "\nIf you signed in during the last minute, the browser may not have saved it yet: try again shortly."
		}
		return "", &ExitError{Code: exitSessionEnded, Msg: msg}
	case status == 0 || status >= 500:
		return "", &ExitError{Code: exitNoAnswer, Msg: fmt.Sprintf("No answer from %s (HTTP %03d). Try again later.", c.URL, status)}
	default:
		return "", fmt.Errorf("HTTP %d on POST /authentication/renew: %s", status, sanitize.Clean(firstRunes(string(body), 200)))
	}
	if v, err := jsonx.Parse(body); err == nil {
		if o, ok := v.(*jsonx.Object); ok {
			if s, ok := o.Get("token").(string); ok {
				return s, nil
			}
		}
	}
	return "", nil
}

// firstRunes is s cut to n characters (invalid UTF-8 becomes U+FFFD).
func firstRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		r = r[:n]
	}
	return string(r)
}

// checkSharedToken: a session about to be installed in a browser (or sent, or stored) is a
// portal login token (not an API key) of the API key's account, not expired.
func checkSharedToken(e *Env, tkn string) error {
	p, ok := auth.Payload(tkn)
	if !ok || !keyRe.MatchString(tkn) {
		return errors.New("That is not an IsardVDI session (not a token).")
	}
	if jsonx.Or(p.Get("type"), "login") != "login" || p.Get("session_id") == "api-key" {
		return errors.New("That is not a portal session (an API key, or another kind of token).")
	}
	if exp, ok := auth.Exp(tkn); !ok || exp <= e.Now().Unix() {
		return errors.New("That session token has expired.")
	}
	if uid := apikeyUserID(e); uid != "" && tokenUserID(tkn) != uid {
		return errors.New("That session belongs to another IsardVDI account than this computer's API key: not used.")
	}
	return nil
}

// webKeepalive renews the browser's session. Exit status: 0 renewed; 3 no portal session in this
// computer's browsers; 4 the session has ended (sign in again in the browser); 75 no answer or a
// server error (try again later). The tray reads "valid until YYYY-MM-DD HH:MM" from stdout.
func webKeepalive(e *Env, args []string) error {
	if len(args) != 0 {
		return errors.New("Usage: isardvdi web keepalive")
	}
	if _, err := e.Config(); err != nil {
		return err
	}
	tkn, err := webBrowserToken(e)
	if err != nil {
		return err
	}
	tkn, err = webRenew(e, tkn)
	if err != nil {
		return err
	}
	if exp, ok := auth.Exp(tkn); ok {
		left := (exp - e.Now().Unix()) / 60
		fmt.Fprintf(e.Out, "Web session renewed: valid until %s (%d min).\n", auth.FormatEpoch(exp), left)
	} else {
		fmt.Fprintln(e.Out, "Web session renewed.")
	}
	return nil
}

// stdinTerminal: stdin is a terminal (tests replace it).
var stdinTerminal = func(e *Env) bool {
	f, ok := e.In.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// webToken (internal) renews this computer's browser session and prints the new token, for
// 'web pull' on the other computer. Only into a pipe: a session must never land on a screen.
func webToken(e *Env, args []string) error {
	if len(args) != 0 {
		return errors.New("Usage: isardvdi web token (it's run by 'isardvdi web pull' on the other computer)")
	}
	if stdoutTerminal(e) {
		return errors.New("'web token' prints a live session: it only writes into a pipe (it's what 'isardvdi web pull' runs here over SSH).")
	}
	tkn, err := webBrowserToken(e)
	if err != nil {
		return err
	}
	tkn, err = webRenew(e, tkn)
	if err != nil {
		return err
	}
	if err := checkSharedToken(e, tkn); err != nil {
		return err
	}
	fmt.Fprintln(e.Out, tkn)
	return nil
}

func (e *Env) webSessionFile() string { return filepath.Join(e.Dir, webSessionName) }

// webReceive (internal) stores a session sent by 'web push' from the other computer, for
// 'web pull' here.
func webReceive(e *Env, args []string) error {
	if len(args) != 0 {
		return errors.New("Usage: isardvdi web receive (it's run by 'isardvdi web push' on the other computer)")
	}
	if stdinTerminal(e) {
		return errors.New("'web receive' reads a session from a pipe (it's what 'isardvdi web push' runs here over SSH).")
	}
	if _, err := e.Config(); err != nil {
		return err
	}
	line, _ := bufio.NewReader(io.LimitReader(e.In, 64<<10)).ReadString('\n')
	tkn := noSpace(line)
	if err := checkSharedToken(e, tkn); err != nil {
		return err
	}
	if err := config.WriteFile(e.webSessionFile(), []byte(tkn+"\n")); err != nil {
		return err
	}
	exp, ok := auth.Exp(tkn)
	fmt.Fprintf(e.Out, "Received the session (until %s, renewable). Here: isardvdi web pull\n", fmtEpoch(exp, ok))
	return nil
}

// peerExit says how ssh ended, for messages ("exit 4").
func peerExit(err error) string {
	var ec interface{ ExitCode() int }
	if errors.As(err, &ec) {
		return fmt.Sprintf("exit %d", ec.ExitCode())
	}
	var xe *ExitError
	if errors.As(err, &xe) {
		return fmt.Sprintf("exit %d", xe.Code)
	}
	return sanitize.Clean(err.Error())
}

// webPull: the session to use in this computer's browser: the other computer's (over SSH, from
// --from or the one remembered), else one it pushed here. Always renewed first, so it's fresh.
func webPull(e *Env, args []string) error {
	from, print := "", false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--from":
			if i+1 >= len(args) {
				return errors.New("--from needs [USER@]HOST")
			}
			from = args[i+1]
			i++
		case "--print":
			print = true
		default:
			return errors.New("Usage: isardvdi web pull [--from [USER@]HOST] [--print]")
		}
	}
	if print && stdoutTerminal(e) {
		return errors.New("--print writes a live session: only into a pipe, never to the screen.")
	}
	if _, err := e.Config(); err != nil {
		return err
	}
	peer, err := webPeer(e, from)
	if err != nil {
		return err
	}
	var tkn string
	file := e.webSessionFile()
	switch _, statErr := os.Stat(file); {
	case peer != "":
		if _, err := sshProgram(e); err != nil {
			return err
		}
		out, err := peerOutput(e, peer, "web token") // no stdin: nothing to send
		if err != nil {
			return fmt.Errorf("Couldn't get the session from %s (%s; see above).", peer, peerExit(err))
		}
		tkn = noSpace(out)
	case statErr == nil:
		b, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		tkn, err = webRenew(e, noSpace(string(b)))
		if err != nil {
			// Ended or unusable: don't try it again. No answer or maintenance: it may still be good.
			var xe *ExitError
			if !(errors.As(err, &xe) && xe.Code == exitNoAnswer) {
				os.Remove(file)
			}
			return err
		}
		tkn = noSpace(tkn)
		if err := checkSharedToken(e, tkn); err != nil {
			return err
		}
		if err := config.WriteFile(file, []byte(tkn+"\n")); err != nil {
			return err
		}
	default:
		return errors.New("No other computer to pull from. Once: isardvdi web pull --from [USER@]HOST\n(the computer whose browser is signed in; a Host from ~/.ssh/config works too).")
	}
	if err := checkSharedToken(e, tkn); err != nil {
		return err
	}
	if print {
		fmt.Fprintln(e.Out, tkn)
		return nil
	}
	if err := webClipboard(e, tkn); err != nil {
		return err
	}
	fmt.Fprintln(e.Out, "Session copied: it stays on the clipboard for 60 s and out of clipboard history.")
	fmt.Fprintln(e.Out, "Now, in your browser, click the 'IsardVDI session' extension's button: Use the shared session")
	fmt.Fprintln(e.Out, "(once: isardvdi web extension).")
	return nil
}

// webPush sends this computer's session to the other one ('web pull' there installs it): from
// this computer's browser if it can be read, else pasted (the extension's "Copy this browser's
// session" button copies it).
func webPush(e *Env, args []string) error {
	to := ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--to":
			if i+1 >= len(args) {
				return errors.New("--to needs [USER@]HOST")
			}
			to = args[i+1]
			i++
		default:
			return errors.New("Usage: isardvdi web push [--to [USER@]HOST]")
		}
	}
	c, err := e.Config()
	if err != nil {
		return err
	}
	peer, err := webPeer(e, to)
	if err != nil {
		return err
	}
	if peer == "" {
		return errors.New("Where to? Once: isardvdi web push --to [USER@]HOST")
	}
	if _, err := sshProgram(e); err != nil {
		return err
	}
	tkn, err := browserPortalToken(e, apikeyUserID(e), 60*time.Second, true)
	if errors.Is(err, errLookupInterrupted) {
		return err
	}
	if err != nil || tkn == "" {
		if e.goos() == "windows" && e.terminal() {
			e.Notef("(On Windows only Firefox's session can be read: Chrome and Edge encrypt their cookies for themselves.)")
		}
		if tkn, err = readPortalToken(e, c.URL); err != nil {
			return err
		}
	}
	tkn, err = webRenew(e, tkn)
	if err != nil {
		return err
	}
	if err := checkSharedToken(e, tkn); err != nil {
		return err
	}
	// On ssh's stdin, never on its command line.
	if err := peerSSH(e, peer, "web receive", strings.NewReader(tkn+"\n"), e.Out); err != nil {
		return fmt.Errorf("Couldn't send the session to %s (%s; see above).", peer, peerExit(err))
	}
	fmt.Fprintln(e.Out, "Sent. On that computer: isardvdi web pull, then the extension's button.")
	return nil
}

func init() {
	register(Spec{Name: "web", Order: HelpOrder("web"), Run: Web,
		Help: `web pull [--from [USER@]HOST] [--print]
    Use one web session on both of your computers, so signing in on one doesn't log the
    other out. Gets the session of the other computer's browser over SSH (HOST is
    remembered; a Host of ~/.ssh/config works), or the one 'web push' sent here; renews
    it, checks it's your account, and puts it on the clipboard for 60 s, out of
    clipboard history (Windows: also out of Win+V history and cloud sync). Then the
    'IsardVDI session' browser extension installs it (one click) and empties the
    clipboard. --print: write it into a pipe instead.
web push [--to [USER@]HOST]
    Send this computer's web session to the other one (from this browser, or pasted:
    the extension's "Copy" button copies it); 'web pull' there installs it. The other
    computer runs the Linux isardvdi (it is reached by SSH).
web link [USER@]HOST [--cloudflare]
    Set up the other computer once: an SSH entry 'isardvdi-peer' in ~/.ssh/config
    (Windows: %USERPROFILE%\.ssh\config) (--cloudflare: through Cloudflare Access,
    with cloudflared), remembered for web pull/push, and a test connection.
web extension [DIR]
    Write the 'IsardVDI session' browser extension (Vivaldi, Chrome, Edge) for this
    portal, to load once with 'Load unpacked'. Windows (and WSL): into your Windows
    user folder.
web keepalive
    Renew the portal session of this computer's web browser, so the portal doesn't ask
    you to sign in again after a while (up to the portal's maximum session time, never
    beyond). The tray can run it every few minutes. Exit status: 3 no session in the
    browser, 4 the session has ended, 75 no answer. On Windows only Firefox's session
    can be read.`})
}
