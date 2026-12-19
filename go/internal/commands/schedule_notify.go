package commands

// What 'schedule run' tells the teacher: a desktop notification (Linux: notify-send; Windows: a
// toast) and, for failures, a phone push through ntfy. Callers pass only text of ours:
// notifications can render markup, and anyone who learns the ntfy topic reads the push.

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/jvidal86/isardvdi-cli/internal/fsperm"
)

var (
	ntfyHTTPSRe = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/[A-Za-z0-9_-]{1,64}$`)
	ntfyLocalRe = regexp.MustCompile(`^http://(localhost|127\.0\.0\.1)(:[0-9]{1,5})?/[A-Za-z0-9_-]{1,64}$`)
	ntfyTokenRe = regexp.MustCompile(`^tk_[A-Za-z0-9]{1,64}$`)

	// Seams for the tests: the HTTP transport of the push (nil: Go's default, with the
	// system's proxy settings) and the computer's name.
	ntfyTransport http.RoundTripper
	hostName      = os.Hostname
)

func (e *Env) ntfyFile() string { return filepath.Join(e.Dir, "ntfy.conf") }

// ntfyConf reads NTFY_URL and NTFY_TOKEN (the last of each; quotes, spaces and CR dropped, as
// bash's tr -d "\"' \r").
func ntfyConf(b []byte) (url, token string) {
	strip := func(s string) string {
		return strings.Map(func(r rune) rune {
			if strings.ContainsRune("\"' \r", r) {
				return -1
			}
			return r
		}, s)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "NTFY_URL="); ok {
			url = strip(v)
		}
		if v, ok := strings.CutPrefix(l, "NTFY_TOKEN="); ok {
			token = strip(v)
		}
	}
	return url, token
}

// ntfyPush sends a phone push through ntfy when <config>/ntfy.conf exists. It never fails the
// caller (the desktop notification and the log still have it), never follows a redirect, and
// never prints the URL or the token (they are the secrets): only fixed text of ours.
func (e *Env) ntfyPush(title, msg, priority string) {
	f := e.ntfyFile()
	if fi, err := os.Stat(f); err != nil || !fi.Mode().IsRegular() {
		return
	}
	note, err := fsperm.Private(f)
	if err != nil {
		e.Notef("%v", err)
		return
	}
	if note != "" {
		e.Notef("%s", note)
	}
	b, err := os.ReadFile(f)
	if err != nil {
		e.Notef("ntfy push not sent: can't read %s.", f)
		return
	}
	url, token := ntfyConf(b)
	if !ntfyHTTPSRe.MatchString(url) && !ntfyLocalRe.MatchString(url) {
		e.Notef("ntfy push not sent: NTFY_URL in %s must be https://HOST/TOPIC (plain http only on localhost).", f)
		return
	}
	if token != "" && !ntfyTokenRe.MatchString(token) {
		e.Notef("ntfy push not sent: NTFY_TOKEN in %s is not an ntfy token (tk_...).", f)
		return
	}
	if priority == "" {
		priority = "high"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", url, strings.NewReader(msg))
	if err != nil {
		e.Notef("ntfy push failed (no connection to the ntfy server?).")
		return
	}
	req.Header.Set("Title", title)
	req.Header.Set("Priority", priority)
	req.Header.Set("Tags", "warning")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	tr := ntfyTransport
	if tr == nil {
		tr = http.DefaultTransport
	}
	c := &http.Client{Transport: tr, Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		e.Notef("ntfy push failed (no connection to the ntfy server?).")
		return
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e.Notef("ntfy push failed (the ntfy server answered HTTP %d).", resp.StatusCode)
	}
}

// schedTestPush: what a failed class start sends, to check the phone gets it.
func (e *Env) schedTestPush(args []string) error {
	if len(args) != 0 {
		return errors.New("Usage: isardvdi schedule test-push")
	}
	f := e.ntfyFile()
	host := shortHost()
	if fi, err := os.Stat(f); err != nil || !fi.Mode().IsRegular() {
		r := make([]byte, 15)
		rand.Read(r)
		topic := host + "-isardvdi-" + strings.ToLower(base32.StdEncoding.EncodeToString(r))
		return fmt.Errorf(`No %s. Create it (only you may read it) with one line, and subscribe to that topic
in the ntfy app on your phone:
    NTFY_URL=https://ntfy.sh/%s`, f, topic)
	}
	e.ntfyPush("IsardVDI: test", "Test from "+host+": failed class starts will look like this.", "default")
	e.schedNotify("test", "Test: failed class starts are also pushed to your phone (ntfy).", "normal")
	fmt.Fprintf(e.Out, "Sent. If the phone shows nothing, check that it subscribes to the topic in %s.\n", f)
	return nil
}

// shortHost: this computer's name, up to the first dot, only characters a topic may have.
func shortHost() string {
	h, _ := hostName()
	h, _, _ = strings.Cut(h, ".")
	h = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return -1
	}, h)
	if len(h) > 20 {
		h = h[:20]
	}
	if h == "" {
		h = "pc"
	}
	return h
}

// toastScript shows a Windows toast. Its text comes from environment variables and goes in as
// XML text nodes: it is never part of the script, so nothing in it can run as PowerShell or
// become toast markup. Windows PowerShell 5.1 (it ships with Windows; PowerShell 7 can't load
// these WinRT types). The toast is shown under PowerShell's app id, as Windows only shows
// toasts of registered apps.
const toastScript = `$ErrorActionPreference = 'Stop'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$x = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$t = $x.GetElementsByTagName('text')
$t.Item(0).AppendChild($x.CreateTextNode($env:ISARDVDI_TOAST_TITLE)) | Out-Null
$t.Item(1).AppendChild($x.CreateTextNode($env:ISARDVDI_TOAST_BODY)) | Out-Null
$app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show([Windows.UI.Notifications.ToastNotification]::new($x))
`

// encodedCommand: a script for powershell -EncodedCommand (base64 of UTF-16LE).
func encodedCommand(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// schedNotify shows a desktop notification, when there is a desktop to show it on. urgency:
// low|normal|critical. Never fails, never waits long.
func (e *Env) schedNotify(name, msg, urgency string) {
	title := "IsardVDI: " + name
	oneLine := func(s string) string {
		return strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f || r >= 0x80 && r <= 0x9f {
				return ' '
			}
			return r
		}, s)
	}
	title, msg = oneLine(title), oneLine(msg)
	if e.goos() == "windows" {
		p, err := e.lookPath("powershell.exe")
		if err != nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, p, "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
			"-EncodedCommand", encodedCommand(toastScript))
		c.Env = append(os.Environ(), "ISARDVDI_TOAST_TITLE="+title, "ISARDVDI_TOAST_BODY="+msg)
		e.run(c)
		return
	}
	p, err := e.lookPath("notify-send")
	if err != nil || e.Getenv("DISPLAY")+e.Getenv("WAYLAND_DISPLAY") == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	e.run(exec.CommandContext(ctx, p, "-u", urgency, "-a", "isardvdi", title, msg))
}
