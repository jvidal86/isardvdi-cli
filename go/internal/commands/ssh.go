package commands

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/jvidal86/isardvdi-cli/internal/jsonx"
	"github.com/jvidal86/isardvdi-cli/internal/sanitize"
	"github.com/jvidal86/isardvdi-cli/internal/validate"
)

const sshUsage = "Usage: isardvdi ssh <desktop> | <deployment> <student> [-l USER] [--bastion] [--no-start] [-- SSH-ARGS...]"

// sshOpts is one ssh connection to the target: pre goes before the destination (tunnel's
// options), note is printed once every check has passed, args go after the destination.
type sshOpts struct {
	user          string
	noStart, bast bool
	pre, args     []string
	note          string
}

// SSH opens a shell (or runs SSH-ARGS) on a desktop: your own over the VPN, a student's (or
// yours with --bastion) through the bastion.
func SSH(e *Env, args []string) error {
	o := sshOpts{}
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--no-start":
			o.noStart = true
		case a == "--bastion":
			o.bast = true
		case a == "-l":
			if i+1 >= len(args) {
				return errors.New("-l needs a username")
			}
			o.user = args[i+1]
			i++
		case a == "--":
			o.args = append([]string{}, args[i+1:]...)
			i = len(args)
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("Unknown flag: %s", sanitize.Clean(a))
		default:
			pos = append(pos, a)
		}
	}
	switch len(pos) {
	case 0:
		return errors.New(sshUsage)
	case 1:
	case 2:
		// Older versions passed a second word to ssh as the remote command.
		if !validate.UUID(pos[0]) {
			deps, err := e.list("/api/v4/items/deployments", "deployments", "deployments")
			if err != nil {
				return err
			}
			if !anyNameHas(deps, pos[0]) {
				return fmt.Errorf("No deployment matches \"%s\". To run a command on a desktop, put it after --:\n    isardvdi ssh %s -- %s",
					sanitize.Clean(pos[0]), shellWord(pos[0], e.goos()), shellWord(pos[1], e.goos()))
			}
		}
	default:
		return errors.New("Too many arguments. Put the remote command after --.\n" + sshUsage)
	}
	if o.user != "" {
		if err := checkSSHUser(o.user); err != nil {
			return err
		}
	}
	t, err := e.resolveTarget(pos)
	if err != nil {
		return err
	}
	return e.sshDesktop(t, o)
}

// anyNameHas: some item's name contains q (case-insensitive, ASCII), as bash's has_text.
func anyNameHas(items []any, q string) bool {
	q = strings.ToLower(q)
	for _, it := range items {
		if m, ok := it.(*jsonx.Object); ok {
			if n := m.Get("name"); n != nil && n != false && strings.Contains(strings.ToLower(jsonx.String(n)), q) {
				return true
			}
		}
	}
	return false
}

// sshDesktop connects to t over the VPN, or through the bastion, and returns ssh's exit status.
func (e *Env) sshDesktop(t *target, o sshOpts) error {
	timeout, err := e.startTimeout()
	if err != nil {
		return err
	}
	// The VPN only reaches your own desktops: a student's is reached through the bastion.
	if o.bast || !t.Own {
		return e.sshBastion(t, o, timeout)
	}
	addr, err := e.ensureStarted(t, timeout, o.noStart, true)
	if errors.Is(err, errStartTimeout) {
		return fmt.Errorf("Timed out after %d s waiting for %s to be Started with an IP", int(timeout.Seconds()), t.ID)
	}
	if err != nil {
		return err
	}
	// The IP comes from the server: check it before it reaches ssh.
	if !validate.IPv4(addr) {
		return fmt.Errorf("The server returned an invalid IP address: %s", sanitize.Clean(addr))
	}
	// 6 s: after a few idle minutes WireGuard first redoes its handshake (measured on Windows:
	// 2.2 s, then 60 ms), and it retries a lost one after 5 s.
	if connDial(addr+":22", sshProbeTimeout) != nil {
		return e.unreachable(addr)
	}
	user := o.user
	if user == "" {
		if c, err := e.Config(); err == nil && c.SSHUser != "" {
			user = c.SSHUser
		} else if u := e.Getenv("SSH_USER"); u != "" {
			user = u
		} else {
			user = "isard"
		}
	}
	if err := checkSSHUser(user); err != nil {
		return err
	}
	ssh, err := e.findSSH()
	if err != nil {
		return err
	}
	e.Notef("Connecting to %s@%s ...", user, addr)
	if o.note != "" {
		e.Notef("%s", o.note)
	}
	// HostKeyAlias pins the host key to the desktop, not to its VPN IP, which IsardVDI reuses
	// between desktops: a changed key then really means a different machine.
	// ForwardAgent/ForwardX11=no override a "Host *" in ~/.ssh/config (-A or -X still can).
	argv := []string{ssh, "-o", "HostKeyAlias=isardvdi-" + t.ID, "-o", "ForwardAgent=no", "-o", "ForwardX11=no"}
	argv = append(argv, o.pre...)
	argv = append(argv, user+"@"+addr)
	argv = append(argv, o.args...)
	return e.execSSH(argv)
}

// execSSH runs ssh in the foreground and passes its exit status on. DISPLAY="" makes ssh ask
// for passwords on the terminal, not through a GUI askpass helper that may never show.
func (e *Env) execSSH(argv []string) error {
	c := &exec.Cmd{Path: argv[0], Args: argv, Env: childEnv("DISPLAY=")}
	return childStatus(e.runChild(c))
}

// findSSH: ssh on PATH; on Windows the built-in OpenSSH client also where Windows installs it.
func (e *Env) findSSH() (string, error) {
	if e.goos() == "windows" {
		var fb []string
		for _, d := range e.winSystemDirs() {
			fb = append(fb, filepath.Join(d, "OpenSSH", "ssh.exe"))
		}
		if p, ok := e.findProgramOr("ssh", fb...); ok {
			return p, nil
		}
		return "", errors.New("ssh.exe not found. Add Windows' OpenSSH client: Settings > System > Optional features > OpenSSH Client.")
	}
	if p, ok := e.findProgramOr("ssh"); ok {
		return p, nil
	}
	return "", errors.New("Missing dependency: ssh")
}

// connVPNIface is the name the tunnel runs under: wg-quick (Linux) and WireGuard for Windows both
// name it after the config file.
const connVPNIface = "isard-vpn"

// unreachable says why port 22 of your desktop can't be reached: the tunnel's state, from this
// computer's interfaces only (the vpn command owns the full check).
func (e *Env) unreachable(addr string) error {
	ifs, _ := connIfaces()
	own, other := false, ""
	mine := connVPNAddr(filepath.Join(e.Dir, "isard-vpn.conf"))
	for _, i := range ifs {
		if !i.Up {
			continue
		}
		if i.Name == connVPNIface {
			own = true
		}
		for _, a := range i.Addrs {
			if mine != "" && a == mine && i.Name != connVPNIface {
				other = i.Name
			}
		}
	}
	switch {
	case own:
		return fmt.Errorf("Cannot reach %s:22 — '%s' interface is up locally, but the tunnel looks stale.\n"+
			"IsardVDI invalidates the WireGuard peer when the web session expires. Refresh it:\n    isardvdi vpn reload", addr, connVPNIface)
	case other != "":
		// New keys would stop this tunnel's own copy: fetch the current ones, then update it.
		return fmt.Errorf("Cannot reach %s:22 — '%s' is up locally, but the tunnel looks stale. Get the\n"+
			"current config (isardvdi vpn config), then update that tunnel's own copy of it.", addr, sanitize.Clean(other))
	default:
		return fmt.Errorf("Cannot reach %s:22 — the IsardVDI WireGuard VPN is not up.\nRun: isardvdi vpn up", addr)
	}
}

var connVPNAddrRe = regexp.MustCompile(`^\s*Address\s*=\s*([0-9.]+)(/[0-9]+)?\s*$`)

// vpnConfAddr: the tunnel's own address in the saved VPN config, or "".
func connVPNAddr(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		if m := connVPNAddrRe.FindStringSubmatch(strings.TrimRight(l, "\r")); m != nil && validate.IPv4(m[1]) {
			return m[1]
		}
	}
	return ""
}

// ---- the bastion: SSH from anywhere into a desktop, through IsardVDI's SSH proxy -------------
// The bastion checks your key (the one in your portal profile: 'isardvdi bastion key'), then
// logs into the desktop over its VPN IP with the user and password stored in its settings.

// sshBastion connects to t through the bastion.
func (e *Env) sshBastion(t *target, o sshOpts, timeout time.Duration) error {
	if o.user != "" {
		return errors.New("-l can't be used through the bastion: it logs in as the user stored in the\n" +
			"desktop's settings in the portal (its credentials), not as one you choose.")
	}
	b, err := e.bastionActive(t.ID)
	if errors.Is(err, errBastionSSHOff) {
		return fmt.Errorf("SSH through the bastion is off for this desktop. Switch it on with:\n    %s", bastionEnableHint(t))
	}
	if err != nil {
		return err
	}
	target, host, port := b.Target, b.Host, b.Port
	c, err := e.API()
	if err != nil {
		return err
	}
	body, err := c.Call("GET", "/api/v4/item/user/bastion-ssh-key", nil)
	if err != nil {
		return err
	}
	v, _ := jsonx.Parse(body)
	key := ""
	if m, ok := v.(*jsonx.Object); ok {
		key = jsonx.String(jsonx.Or(m.Get("ssh_key"), ""))
	}
	if key == "" {
		return errors.New("Your portal profile has no SSH key, and the bastion only lets in that key.\n" +
			"Add your public key: isardvdi bastion key " + e.bastionKeyHint())
	}
	// The bastion only connects to a Started desktop that has its VPN IP. A student's desktop
	// given by id alone has no known deployment, so no IP to watch: Started is enough there.
	needIP := t.Own || t.Dep != ""
	_, err = e.ensureStarted(t, timeout, o.noStart, needIP)
	if errors.Is(err, errStartTimeout) {
		if needIP {
			return fmt.Errorf("No VPN IP after %d s. The bastion reaches the desktop through its\n"+
				"WireGuard VPN card: check inside it that the card is up and on DHCP (isardvdi console ...).", int(timeout.Seconds()))
		}
		return fmt.Errorf("Timed out after %d s waiting for the desktop to start.", int(timeout.Seconds()))
	}
	if err != nil {
		return err
	}
	hp := fmt.Sprintf("%s:%d", host, port)
	if err := e.bastionHostConfirmed(hp); err != nil {
		return err
	}
	ssh, err := e.findSSH()
	if err != nil {
		return err
	}
	e.Notef("Connecting through the bastion (%s) ...", hp)
	if o.note != "" {
		e.Notef("%s", o.note)
	}
	// One host key for every desktop: the bastion's. The desktop's own key is checked by the
	// bastion, not by you. ForwardAgent/ForwardX11=no as for VPN connections.
	argv := []string{ssh, "-p", fmt.Sprint(port), "-o", "ForwardAgent=no", "-o", "ForwardX11=no"}
	argv = append(argv, o.pre...)
	argv = append(argv, target+"@"+host)
	argv = append(argv, o.args...)
	return e.execSSH(argv)
}

// ---- tunnel: ports of a desktop on this computer's localhost ----------------------------------

const tunnelUsage = `Usage: isardvdi tunnel <desktop> | <deployment> <student> PORT-SPEC... [-l USER] [--bastion] [--no-start]
  PORT-SPEC: PORT (the same port here and there), LOCAL:PORT, or LOCAL:HOST:PORT (HOST as the
  desktop sees it, e.g. a container's IP). Example: isardvdi tunnel athena 15432:5432`

var tunnelHostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)

// Tunnel forwards ports of a desktop to 127.0.0.1 here, over the same ssh as SSH, until Ctrl-C.
func Tunnel(e *Env, args []string) error {
	o := sshOpts{}
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--no-start":
			o.noStart = true
		case a == "--bastion":
			o.bast = true
		case a == "-l":
			if i+1 >= len(args) {
				return errors.New("-l needs a username")
			}
			o.user = args[i+1]
			i++
		case a == "-h" || a == "--help":
			fmt.Fprintln(e.Out, tunnelUsage)
			return nil
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("Unknown flag: %s\n%s", sanitize.Clean(a), tunnelUsage)
		default:
			pos = append(pos, a)
		}
	}
	// The first word is always the desktop; after it, a word starting with a digit is a port.
	var tgt, specs []string
	for _, w := range pos {
		if len(tgt) > 0 && w != "" && w[0] >= '0' && w[0] <= '9' {
			specs = append(specs, w)
		} else {
			tgt = append(tgt, w)
		}
	}
	if len(tgt) < 1 || len(tgt) > 2 || len(specs) < 1 {
		return errors.New(tunnelUsage)
	}
	if o.user != "" {
		if err := checkSSHUser(o.user); err != nil {
			return err
		}
	}
	var fwd, notes []string
	seen := map[int]bool{}
	for _, spec := range specs {
		parts := strings.Split(spec, ":")
		var ls, host, rs string
		switch len(parts) {
		case 1:
			ls, host, rs = parts[0], "localhost", parts[0]
		case 2:
			ls, host, rs = parts[0], "localhost", parts[1]
		case 3:
			ls, host, rs = parts[0], parts[1], parts[2]
		default:
			return fmt.Errorf("Invalid port spec \"%s\".\n%s", sanitize.Clean(spec), tunnelUsage)
		}
		lport, ok1 := decimalPort(ls)
		rport, ok2 := decimalPort(rs)
		if !ok1 || !ok2 {
			return fmt.Errorf("Invalid port spec \"%s\": ports are 1-65535.", sanitize.Clean(spec))
		}
		if !tunnelHostRe.MatchString(host) {
			return fmt.Errorf("Invalid host \"%s\" in \"%s\".", sanitize.Clean(host), sanitize.Clean(spec))
		}
		if seen[lport] {
			return fmt.Errorf("Local port %d is given twice.", lport)
		}
		seen[lport] = true
		// Fail now, with a clear reason, rather than after connecting (ssh would only say
		// "Address already in use").
		if busy, denied := e.localPortState(lport); denied {
			if e.goos() == "windows" {
				return fmt.Errorf("Windows doesn't let programs use local port %d (a range reserved by Hyper-V, WSL or Docker?\n"+
					"see: netsh interface ipv4 show excludedportrange protocol=tcp). Pick another: isardvdi tunnel ... %d:%s:%d",
					lport, 18000+lport%1000, host, rport)
			}
			return fmt.Errorf("Local port %d needs root here (ports below 1024 do). Use 1024 or more: isardvdi tunnel ... %d:%s:%d",
				lport, 8000+lport%1000, host, rport)
		} else if busy {
			other := lport + 1
			if lport == 65535 {
				other = lport - 1
			}
			see := fmt.Sprintf("ss -ltnp 'sport = :%d'", lport)
			if e.goos() == "windows" {
				see = fmt.Sprintf("netstat -ano | findstr :%d", lport)
			}
			return fmt.Errorf("Local port %d is already in use (another tunnel? see: %s).\nPick a free one: isardvdi tunnel ... %d:%s:%d",
				lport, see, other, host, rport)
		}
		// 127.0.0.1 only: other computers on your network can't use the tunnel.
		fwd = append(fwd, "-L", fmt.Sprintf("127.0.0.1:%d:%s:%d", lport, host, rport))
		notes = append(notes, fmt.Sprintf("  localhost:%d -> %s:%d on the desktop", lport, host, rport))
	}
	t, err := e.resolveTarget(tgt)
	if err != nil {
		return err
	}
	o.pre = append([]string{"-N", "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3"}, fwd...)
	o.note = "Tunnel open once ssh has logged in; it stays open until you press Ctrl+C:\n" + strings.Join(notes, "\n")
	return e.sshDesktop(t, o)
}

// localPortBusy: something already answers on 127.0.0.1:port, or this program can't listen
// there. Both checks: on Windows a listener on 0.0.0.0 doesn't stop a bind on 127.0.0.1 (it
// would only take some of the connections), but it answers the dial.
func (e *Env) localPortBusy(port int) bool {
	busy, denied := e.localPortState(port)
	return busy || denied
}

// localPortState: busy (in use), or denied (not in use, but this user may not listen there:
// below 1024 on Linux, a reserved range on Windows).
func (e *Env) localPortState(port int) (busy, denied bool) {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	if connDial(addr, time.Second) == nil {
		return true, false
	}
	err := connListen(addr)
	if err == nil {
		return false, false
	}
	if portDenied(err) {
		return false, true
	}
	return true, false
}

func init() {
	register(Spec{Name: "ssh", Order: HelpOrder("ssh"), Run: SSH,
		Help: `ssh <desktop> | <deployment> <student> [-l USER] [--bastion] [--no-start] [-- SSH-ARGS...]
    SSH into a (running) desktop. If it isn't running, it's auto-started first (suppress
    with --no-start). Your own desktops are reached over the VPN; SSH user resolution order:
      1. -l flag
      2. SSH_USER from the config file, else the SSH_USER environment variable
      3. fallback "isard"
    A student's desktop is reached through the bastion (the VPN only reaches yours), as is
    yours with --bastion: it logs in as the user stored in the desktop's settings, so -l
    doesn't apply. Anything after -- is forwarded to ssh (a remote command too:
    isardvdi ssh hermes -- uptime). Uses ssh (Windows: the built-in OpenSSH client).`})
	register(Spec{Name: "tunnel", Aliases: []string{"forward"}, Order: HelpOrder("tunnel"), Run: Tunnel,
		Help: `tunnel <desktop> | <deployment> <student> PORT-SPEC... [-l USER] [--bastion] [--no-start]
    Forward ports of a desktop to this computer's localhost (only), over the same ssh as
    'ssh' (VPN, or the bastion), until Ctrl+C. PORT-SPEC: PORT, LOCAL:PORT, or
    LOCAL:HOST:PORT with HOST as the desktop sees it. E.g. PostgreSQL on athena for
    pgAdmin: isardvdi tunnel athena 15432:5432`})
}

// sshProbeTimeout: how long the port-22 check before ssh waits (see sshDesktop).
const sshProbeTimeout = 6 * time.Second
