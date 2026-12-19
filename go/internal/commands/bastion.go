package commands

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/jvidal86/isardvdi-cli/internal/config"
	"github.com/jvidal86/isardvdi-cli/internal/jsonx"
	"github.com/jvidal86/isardvdi-cli/internal/sanitize"
	"github.com/jvidal86/isardvdi-cli/internal/sshkey"
	"github.com/jvidal86/isardvdi-cli/internal/validate"
)

// Bastion: SSH from the internet into a desktop, through IsardVDI's SSH proxy. The bastion
// checks your key (the one in your portal profile: 'isardvdi bastion key'), then logs into the
// desktop over its VPN IP with the user and password stored in the desktop's settings.

// errBastionSSHOff: SSH through the bastion is off for that desktop (bash: bastion_conn's rc 3).
var errBastionSSHOff = errors.New("SSH through the bastion is off for this desktop")

// bastionConn is where ssh connects for a desktop through the bastion: the target (the ssh
// user), the bastion's host and port, each checked (they reach ssh's command line).
type bastionConn struct {
	Target, Host string
	Port         int
}

var bastionHostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$`)

// decimalPort reads 1-65535 written with up to 5 digits; leading zeros are decimal ("0443").
func decimalPort(s string) (int, bool) {
	if len(s) < 1 || len(s) > 5 || strings.Trim(s, "0123456789") != "" {
		return 0, false
	}
	n, _ := strconv.Atoi(s)
	return n, n >= 1 && n <= 65535
}

// bastionActive reads a desktop's bastion target. errBastionSSHOff when SSH through it is off
// (checked first: a desktop with no bastion target yet reports bastion_enabled false too).
func (e *Env) bastionActive(id string) (*bastionConn, error) {
	c, err := e.API()
	if err != nil {
		return nil, err
	}
	body, err := c.Call("GET", "/api/v4/item/desktop/"+id+"/bastion/active", nil)
	if err != nil {
		return nil, err
	}
	v, _ := jsonx.Parse(body)
	info, ok := v.(*jsonx.Object)
	if !ok {
		return nil, errors.New("Unexpected answer from the server (not a bastion target).")
	}
	ssh, _ := info.Get("ssh").(*jsonx.Object)
	if ssh == nil || jsonx.String(ssh.Get("enabled")) != "true" {
		return nil, errBastionSSHOff
	}
	if jsonx.String(info.Get("bastion_enabled")) != "true" {
		return nil, errors.New("The bastion is switched off on this portal.")
	}
	b := &bastionConn{Target: jsonx.String(jsonx.Or(info.Get("id"), "")), Host: jsonx.String(jsonx.Or(info.Get("bastion_domain"), ""))}
	port := jsonx.String(jsonx.Or(info.Get("bastion_ssh_port"), "22"))
	if !validate.UUID(b.Target) {
		return nil, fmt.Errorf("The server returned an invalid bastion target: %s", sanitize.Clean(b.Target))
	}
	if !bastionHostRe.MatchString(b.Host) {
		return nil, fmt.Errorf("The server returned an invalid bastion host: %s", sanitize.Clean(b.Host))
	}
	if b.Port, ok = decimalPort(port); !ok {
		return nil, fmt.Errorf("The server returned an invalid bastion port: %s", sanitize.Clean(port))
	}
	return b, nil
}

// bastionEnableHint is the command that switches the bastion on for t.
func bastionEnableHint(t *target) string {
	switch {
	case t.Own:
		return "isardvdi bastion on --desktop " + t.ID
	case t.Dep != "":
		return "isardvdi bastion on " + t.Dep + "   (for the whole deployment)"
	}
	return "isardvdi bastion on <deployment>"
}

// bastionHostFile remembers the bastion host:port the user accepted.
func (e *Env) bastionHostFile() string { return filepath.Join(e.Dir, "bastion-host") }

// bastionHostConfirmed: the bastion host comes from the server, and ssh would offer your keys
// to it and open a shell there. Remembered the first time; a different one later needs a yes.
func (e *Env) bastionHostConfirmed(hostPort string) error {
	f := e.bastionHostFile()
	b, _ := os.ReadFile(f)
	known := strings.TrimRight(string(b), "\r\n")
	if hostPort == known {
		return nil
	}
	if known == "" {
		e.Notef("Bastion: %s (first use; remembered in %s).", hostPort, f)
	} else {
		e.Notef("The portal now names a different bastion: %s (it was %s).", hostPort, sanitize.Clean(known))
		yes, err := e.confirm("Connect to " + hostPort + "?")
		if err != nil {
			return err
		}
		if !yes {
			return fmt.Errorf("Not connected. If this is expected, delete %s.", f)
		}
	}
	return config.WriteFile(f, []byte(hostPort+"\n"))
}

// shellWord quotes s for the user's shell when it needs it (bash's printf %q, readable): as it
// is when safe, else in single quotes (Windows: double quotes, for PowerShell and cmd).
func shellWord(s, goos string) string {
	s = sanitize.Cell(s)
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@%_+=:,./-") == "" {
		return s
	}
	if goos == "windows" {
		return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

const bastionUsage = `Usage: isardvdi bastion status <deployment> [<student>] | --desktop <desktop>
       isardvdi bastion on|off <deployment>... [--port N] | --desktop <desktop> [--port N]
       isardvdi bastion key [PUBLIC-KEY-FILE]`

// Bastion: bastion status | on | off | key.
func Bastion(e *Env, args []string) error {
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "status":
		return e.bastionStatus(args)
	case "on", "off":
		return e.bastionSet(sub, args)
	case "key":
		return e.bastionKey(args)
	}
	return errors.New(bastionUsage)
}

// bastionArgs: --desktop <desktop> (one of yours), --port N, and the rest (deployments, or a
// deployment and a student).
type bastionArgs struct {
	desktop string
	port    int // 0: not given
	pos     []string
}

func parseBastionArgs(args []string) (*bastionArgs, error) {
	b := &bastionArgs{}
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--desktop":
			if i+1 >= len(args) {
				return nil, errors.New("--desktop needs a desktop")
			}
			i++
			b.desktop = args[i]
		case a == "--port":
			n, ok := 0, false
			if i+1 < len(args) {
				n, ok = decimalPort(args[i+1])
			}
			if !ok {
				return nil, errors.New("--port needs a port number (1-65535)")
			}
			i++
			b.port = n
		case strings.HasPrefix(a, "-"):
			return nil, fmt.Errorf("Unknown flag: %s", sanitize.Clean(a))
		default:
			b.pos = append(b.pos, a)
		}
	}
	return b, nil
}

// getJSONObject GETs path and returns the JSON object it answers.
func (e *Env) getJSONObject(path, what string) (*jsonx.Object, error) {
	c, err := e.API()
	if err != nil {
		return nil, err
	}
	body, err := c.Call("GET", path, nil)
	if err != nil {
		return nil, err
	}
	v, _ := jsonx.Parse(body)
	o, ok := v.(*jsonx.Object)
	if !ok {
		return nil, fmt.Errorf("Unexpected answer from the server (not %s).", what)
	}
	return o, nil
}

func bastionOnOff(v any) string {
	if jsonx.Truthy(v) {
		return "on"
	}
	return "off"
}

// subObject is the object under key, or nil (missing or null). Anything else is an error: the
// settings are written back, and a field we don't understand must not be lost or mangled.
func subObject(o *jsonx.Object, key string) (*jsonx.Object, error) {
	switch v := o.Get(key).(type) {
	case nil:
		return nil, nil
	case *jsonx.Object:
		return v, nil
	}
	return nil, fmt.Errorf("Unexpected answer from the server (%s is not an object).", key)
}

func (e *Env) bastionStatus(args []string) error {
	b, err := parseBastionArgs(args)
	if err != nil {
		return err
	}
	if b.port != 0 {
		return errors.New("--port only applies to on")
	}
	if b.desktop != "" || len(b.pos) == 2 {
		var t *target
		if b.desktop != "" {
			if len(b.pos) != 0 {
				return errors.New("Give either --desktop or a deployment, not both.")
			}
			t, err = e.resolveTarget([]string{b.desktop})
		} else {
			t, err = e.resolveTarget(b.pos)
		}
		if err != nil {
			return err
		}
		conn, err := e.bastionActive(t.ID)
		if errors.Is(err, errBastionSSHOff) {
			fmt.Fprintf(e.Out, "SSH through the bastion: off. Switch it on with: %s\n", bastionEnableHint(t))
			return nil
		}
		if err != nil {
			return err
		}
		fmt.Fprintln(e.Out, "SSH through the bastion: on.")
		if b.desktop != "" {
			fmt.Fprintf(e.Out, "Connect with: isardvdi ssh %s\n", shellWord(b.desktop, e.goos()))
		} else {
			fmt.Fprintf(e.Out, "Connect with: isardvdi ssh %s %s\n", shellWord(b.pos[0], e.goos()), shellWord(b.pos[1], e.goos()))
		}
		fmt.Fprintf(e.Out, "         (or: ssh %s@%s -p %d)\n", conn.Target, conn.Host, conn.Port)
		return nil
	}
	if len(b.pos) != 1 {
		return errors.New("Usage: isardvdi bastion status <deployment> [<student>] | --desktop <desktop>")
	}
	dep, err := e.findDeployment(b.pos[0])
	if err != nil {
		return err
	}
	cfg, err := e.getJSONObject("/api/v4/item/deployment/"+dep+"/bastion", "a bastion setting")
	if err != nil {
		return err
	}
	ssh, err := subObject(cfg, "ssh")
	if err != nil {
		return err
	}
	http, err := subObject(cfg, "http")
	if err != nil {
		return err
	}
	if ssh == nil {
		ssh = jsonx.NewObject()
	}
	if http == nil {
		http = jsonx.NewObject()
	}
	fmt.Fprintf(e.Out, "SSH through the bastion: %s (desktop port %s)\n", bastionOnOff(ssh.Get("enabled")),
		sanitize.Cell(jsonx.String(jsonx.Or(ssh.Get("port"), json.Number("22")))))
	fmt.Fprintf(e.Out, "HTTP through the bastion: %s\n", bastionOnOff(http.Get("enabled")))
	return nil
}

func (e *Env) bastionSet(action string, args []string) error {
	on := action == "on"
	b, err := parseBastionArgs(args)
	if err != nil {
		return err
	}
	if b.desktop != "" && len(b.pos) != 0 {
		return errors.New("Give either --desktop or deployments, not both.")
	}
	if b.desktop == "" && len(b.pos) == 0 {
		return errors.New("Usage: isardvdi bastion on|off <deployment>... [--port N] | --desktop <desktop> [--port N]")
	}
	c, err := e.API()
	if err != nil {
		return err
	}
	if b.desktop != "" {
		t, err := e.resolveTarget([]string{b.desktop})
		if err != nil {
			return err
		}
		if !t.Own {
			return fmt.Errorf("That desktop isn't yours. A student's desktop gets the bastion from its\ndeployment: isardvdi bastion %s <deployment>", action)
		}
		// Read, change ssh, write back: this endpoint replaces the keys, HTTP settings and
		// domains it is given, so pass the current ones along.
		cur, err := e.getJSONObject("/api/v4/item/desktop/"+t.ID+"/bastion", "a bastion setting")
		if err != nil {
			return err
		}
		ssh, err := subObject(cur, "ssh")
		if err != nil {
			return err
		}
		// jq: (.ssh // {}) + {enabled, authorized_keys: (.ssh.authorized_keys // [])} + {port}:
		// every other field kept, in its place.
		newSSH := jsonx.NewObject()
		if ssh == nil {
			ssh = jsonx.NewObject()
		}
		for _, k := range ssh.Keys() {
			newSSH.Put(k, ssh.Get(k))
		}
		newSSH.Put("enabled", on)
		newSSH.Put("authorized_keys", jsonx.Or(ssh.Get("authorized_keys"), []any{}))
		if b.port != 0 {
			newSSH.Put("port", b.port)
		}
		out := jsonx.NewObject()
		out.Put("ssh", newSSH)
		out.Put("http", jsonx.Or(cur.Get("http"), map[string]any{"enabled": false}))
		out.Put("domains", jsonx.Or(cur.Get("domains"), []any{}))
		body, err := json.Marshal(out)
		if err != nil {
			return err
		}
		if _, err := c.Call("PUT", "/api/v4/item/desktop/"+t.ID+"/bastion", body); err != nil {
			return err
		}
		fmt.Fprintf(e.Out, "SSH through the bastion is now %s for %s.\n", action, t.ID)
		if on {
			fmt.Fprintf(e.Out, "Connect with: isardvdi ssh %s --bastion\n", shellWord(b.desktop, e.goos()))
		}
		return nil
	}
	var names []any // only for the messages: a failure to list them changes nothing
	for _, q := range b.pos {
		dep, err := e.findDeployment(q)
		if err != nil {
			return err
		}
		cur, err := e.getJSONObject("/api/v4/item/deployment/"+dep+"/bastion", "a bastion setting")
		if err != nil {
			return err
		}
		ssh, err := subObject(cur, "ssh")
		if err != nil {
			return err
		}
		newSSH := jsonx.NewObject()
		newSSH.Put("enabled", on)
		if b.port != 0 {
			newSSH.Put("port", b.port)
		} else if ssh != nil && jsonx.Truthy(ssh.Get("port")) {
			newSSH.Put("port", ssh.Get("port"))
		} else {
			newSSH.Put("port", 22)
		}
		out := jsonx.NewObject()
		out.Put("ssh", newSSH)
		out.Put("http", jsonx.Or(cur.Get("http"), map[string]any{"enabled": false}))
		body, err := json.Marshal(out)
		if err != nil {
			return err
		}
		if _, err := c.Call("PUT", "/api/v4/item/deployment/"+dep+"/bastion", body); err != nil {
			return err
		}
		if names == nil {
			if names, _ = e.deploymentList(); names == nil {
				names = []any{}
			}
		}
		name := ""
		if d := byID(names, dep); d != nil {
			name = sanitize.Cell(jsonx.String(d.Get("name")))
		}
		fmt.Fprintf(e.Out, "SSH through the bastion is now %s for every desktop of \"%s\".\n", action, name)
	}
	if on {
		fmt.Fprintln(e.Out, "Connect with: isardvdi ssh <deployment> <student>")
	}
	return nil
}

// bastionKeyHint is the usual public key file, written for the user's shell.
func (e *Env) bastionKeyHint() string {
	if e.goos() == "windows" {
		if h, err := e.home(); err == nil {
			return shellWord(filepath.Join(h, ".ssh", "id_ed25519.pub"), "windows")
		}
	}
	return "~/.ssh/id_ed25519.pub"
}

// expandHome: a leading ~ is the home folder (PowerShell and cmd don't expand it for programs).
func (e *Env) expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") || (e.goos() == "windows" && strings.HasPrefix(p, `~\`)) {
		if h, err := e.home(); err == nil {
			return filepath.Join(h, p[1:])
		}
	}
	return p
}

var (
	keyFileSkipRe  = regexp.MustCompile(`^[ \t\v\f\r]*(#|$)`)
	bastionKeyPath = "/api/v4/item/user/bastion-ssh-key"
)

func (e *Env) bastionKey(args []string) error {
	if len(args) == 0 {
		o, err := e.getJSONObject(bastionKeyPath, "a key setting")
		if err != nil {
			return err
		}
		cur := jsonx.String(jsonx.Or(o.Get("ssh_key"), ""))
		if cur == "" {
			fmt.Fprintf(e.Out, "No SSH key in your portal profile. Add one: isardvdi bastion key %s\n", e.bastionKeyHint())
			return nil
		}
		if k, err := sshkey.Parse(strings.TrimSpace(cur)); err == nil {
			fmt.Fprintln(e.Out, sanitize.Clean(k.String()))
		} else {
			r := []rune(cur)
			if len(r) > 40 {
				r = r[:40]
			}
			fmt.Fprintf(e.Out, "A key is set, but it couldn't be read: %s...\n", sanitize.Cell(string(r)))
		}
		return nil
	}
	if len(args) != 1 {
		return errors.New("Usage: isardvdi bastion key [PUBLIC-KEY-FILE]")
	}
	file := e.expandHome(args[0])
	shown := sanitize.Clean(args[0])
	st, err := os.Stat(file)
	if err != nil || !st.Mode().IsRegular() {
		return fmt.Errorf("No such file: %s", shown)
	}
	if st.Size() > 1<<20 {
		return fmt.Errorf("%s doesn't look like an SSH public key.", shown)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return fmt.Errorf("Could not read %s: %v", shown, err)
	}
	// Only a public key leaves this computer: never send a private key by mistake.
	if strings.Contains(string(data), "PRIVATE KEY") {
		return fmt.Errorf("%s is a PRIVATE key. Give the .pub file next to it.", shown)
	}
	var lines []string
	for _, l := range strings.Split(string(data), "\n") {
		l = strings.TrimRight(l, "\r")
		if !keyFileSkipRe.MatchString(l) {
			lines = append(lines, l)
		}
	}
	if len(lines) != 1 {
		return fmt.Errorf("%s must hold exactly one public key.", shown)
	}
	k, err := sshkey.Parse(lines[0])
	if err != nil {
		return fmt.Errorf("%s doesn't look like an SSH public key.", shown)
	}
	body, err := json.Marshal(map[string]string{"ssh_key": lines[0]})
	if err != nil {
		return err
	}
	c, err := e.API()
	if err != nil {
		return err
	}
	if _, err := c.Call("PUT", bastionKeyPath, body); err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "Your portal profile's SSH key is now: %s\n", sanitize.Clean(k.String()))
	fmt.Fprintln(e.Out, "The bastion lets this key into your desktops and your deployments' desktops.")
	return nil
}

func init() {
	register(Spec{Name: "bastion", Order: HelpOrder("bastion"), Run: Bastion,
		Help: `bastion status <deployment> [<student>] | --desktop <desktop>
    Whether SSH through the bastion is on.
bastion on|off <deployment>... [--port N] | --desktop <desktop> [--port N]
    Switch SSH through the bastion on or off for every desktop of a deployment, or for
    one of your own desktops. --port: the desktop's SSH port (22). The bastion
    (bastion.<portal>, port 443) is open to the internet: it lets in the key in your
    profile (and each student's own key into their desktop), then logs in with the
    desktop's stored password.
bastion key [PUBLIC-KEY-FILE]
    Show, or set, the SSH public key in your portal profile: the one the bastion lets in.`})
}
