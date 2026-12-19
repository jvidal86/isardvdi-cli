package commands

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jvidal86/isardvdi-cli/internal/config"
	"github.com/jvidal86/isardvdi-cli/internal/fsperm"
	"github.com/jvidal86/isardvdi-cli/internal/sanitize"
	"github.com/jvidal86/isardvdi-cli/internal/validate"
	"github.com/jvidal86/isardvdi-cli/internal/wgconf"
	"github.com/jvidal86/isardvdi-cli/internal/wgwin"
)

// The IsardVDI WireGuard tunnel: the config file <config dir>/isard-vpn.conf (it holds the
// private key: written atomically, private, never printed), brought up
//   - on Linux by NetworkManager (nmcli) when it has a connection made from the same config,
//     else by wg-quick as root (sudo in a terminal, else sudo -n, else pkexec);
//   - on Windows by WireGuard for Windows' tunnel service (wireguard.exe /installtunnelservice),
//     which needs administrator rights. That service, running as SYSTEM, reads the config from
//     its path at every start (it is not copied anywhere) and starts with Windows until it is
//     uninstalled ('vpn down').

const (
	vpnIface      = "isard-vpn"                 // the tunnel's name: the config file's name
	vpnWinService = "WireGuardTunnel$isard-vpn" // WireGuard for Windows' service for it
	vpnUsage      = "Usage: isardvdi vpn status|up|down|config|reload"

	vpnByWgQuick   = "wg-quick"       // Linux: this program runs it with wg-quick
	vpnByNM        = "networkmanager" // Linux: a NetworkManager connection made from the config
	vpnByWireGuard = "wireguard"      // Windows: this program runs it as a tunnel service
	vpnByOther     = "other"          // a tool this program can't drive
)

// Seams for what e.run can't fake: tests replace them all.
var (
	vpnResolvConf   = "/etc/resolv.conf"
	vpnOSRelease    = "/proc/sys/kernel/osrelease"
	vpnIsElevated   = wgwin.IsElevated
	vpnRunAs        = wgwin.RunAs
	vpnQueryService = wgwin.QueryService
	vpnAdapters     = wgwin.Adapters
	vpnWaitTimeout  = 30 * time.Second // Windows: for the tunnel service to start or go
)

func (e *Env) vpnFile() string       { return filepath.Join(e.Dir, vpnIface+".conf") }
func (e *Env) vpnRoutesFile() string { return filepath.Join(e.Dir, "vpn-routes") }
func (e *Env) vpnWindows() bool      { return e.goos() == "windows" }

// vpnOurs: the value of vpnState.By when this program runs the tunnel itself.
func (e *Env) vpnOurs() string {
	if e.vpnWindows() {
		return vpnByWireGuard
	}
	return vpnByWgQuick
}

// vpnReadTrim reads a file as bash's $(cat f) does: trailing newlines dropped, "" if missing.
func vpnReadTrim(path string) string {
	b, _ := os.ReadFile(path)
	return strings.TrimRight(string(b), "\n")
}

// vpnOut runs a program found in PATH and returns its standard output.
func (e *Env) vpnOut(name string, args ...string) (string, error) {
	p, err := e.lookPath(name)
	if err != nil {
		return "", err
	}
	c := exec.Command(p, args...)
	var out bytes.Buffer
	c.Stdout = &out
	err = e.run(c)
	return out.String(), err
}

// vpnRunChild runs a program the user may interrupt (sudo's password prompt, wg-quick): while it
// runs, Ctrl-C reaches it (same terminal) and this program waits for it to finish, instead of
// dying first and leaving it half-done.
func (e *Env) vpnRunChild(c *exec.Cmd) error {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt)
	defer signal.Stop(ch)
	return e.run(c)
}

// vpnExitCode is a program's exit code, or -1 when it didn't run to an exit.
func vpnExitCode(err error) int {
	if err == nil {
		return 0
	}
	var x interface{ ExitCode() int }
	if errors.As(err, &x) {
		return x.ExitCode()
	}
	return -1
}

func vpnFailed(what string, err error) error {
	if c := vpnExitCode(err); c >= 0 {
		return fmt.Errorf("%s failed (exit %d).", what, c)
	}
	return fmt.Errorf("%s failed: %v", what, err)
}

// ---- What the tunnel's routes must never cover --------------------------------------------

var (
	vpnDevRe  = regexp.MustCompile(`^[A-Za-z0-9_.:][A-Za-z0-9_.:@-]{0,31}$`)
	vpnWGWord = regexp.MustCompile(`(^|[^A-Za-z0-9_])wireguard([^A-Za-z0-9_]|$)`)
	vpnIPv4Re = regexp.MustCompile(`^[0-9]+(\.[0-9]+){3}$`)
)

// vpnTunnelIfaces (Linux): the IsardVDI tunnel's interfaces. wg-quick names it after the
// config file, but NetworkManager may bring the same config up under another name: that one is
// the WireGuard interface holding the saved config's address.
func (e *Env) vpnTunnelIfaces() []string {
	out := []string{vpnIface}
	addr := wgconf.Address(vpnReadTrim(e.vpnFile()))
	if !validate.IPv4(addr) {
		return out
	}
	list, _ := e.vpnOut("ip", "-4", "-o", "addr", "show")
	for _, line := range strings.Split(list, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || strings.SplitN(f[3], "/", 2)[0] != addr || !vpnDevRe.MatchString(f[1]) {
			continue
		}
		dev := f[1]
		if d, _ := e.vpnOut("ip", "-d", "link", "show", "dev", dev); vpnWGWord.MatchString(d) && !vpnHas(out, dev) {
			out = append(out, dev)
		}
	}
	return out
}

func vpnHas(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// vpnLocalNetworks: what a VPN route must never cover: the networks this computer is directly
// on (LAN, Docker, ...), other than the IsardVDI tunnel, plus its default gateway and DNS
// servers, which can be private addresses reached through the router (a school's 10.x DNS).
func (e *Env) vpnLocalNetworks() ([]string, error) {
	if e.vpnWindows() {
		return e.vpnLocalNetworksWindows()
	}
	var out []string
	skip := e.vpnTunnelIfaces()
	routes, err := e.vpnOut("ip", "-4", "-o", "route", "show", "scope", "link")
	if err != nil {
		return nil, fmt.Errorf("Couldn't read this computer's networks (ip route): %v", err)
	}
	for _, line := range strings.Split(routes, "\n") {
		if f := strings.Fields(line); len(f) >= 3 && f[1] == "dev" && !vpnHas(skip, f[2]) {
			out = append(out, f[0])
		}
	}
	def, _ := e.vpnOut("ip", "-4", "route", "show", "default")
	for _, line := range strings.Split(def, "\n") {
		f := strings.Fields(line)
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "via" {
				out = append(out, f[i+1])
			}
		}
	}
	if b, err := os.ReadFile(vpnResolvConf); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if f := strings.Fields(line); len(f) >= 2 && f[0] == "nameserver" {
				out = append(out, f[1])
			}
		}
	}
	// systemd-resolved: /etc/resolv.conf names only its stub; these are the real upstream servers.
	if p, err := e.lookPath("resolvectl"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, p, "dns")
		var b bytes.Buffer
		c.Stdout = &b
		_ = e.run(c)
		for _, w := range strings.Fields(b.String()) {
			if vpnIPv4Re.MatchString(w) {
				out = append(out, w)
			}
		}
	}
	return out, nil
}

// vpnLocalNetworksWindows: the same from the adapters' settings. Failing to read them refuses
// the config: an empty list would accept a route over the LAN.
func (e *Env) vpnLocalNetworksWindows() ([]string, error) {
	ads, err := vpnAdapters()
	if err != nil {
		return nil, fmt.Errorf("Could not read this computer's networks (needed to check the VPN routes): %v", err)
	}
	addr := wgconf.Address(vpnReadTrim(e.vpnFile()))
	var out []string
	for _, a := range ads {
		if !a.Up || vpnWinIsTunnel(a, addr) {
			continue
		}
		for _, p := range a.Addrs {
			out = append(out, p.Masked().String())
		}
		for _, g := range a.Gateways {
			out = append(out, g.String())
		}
		for _, d := range a.DNS {
			out = append(out, d.String())
		}
	}
	return out, nil
}

// vpnWinIsTunnel: the adapter is the IsardVDI tunnel (by name, or holding its address).
func vpnWinIsTunnel(a wgwin.Adapter, addr string) bool {
	if strings.EqualFold(a.Name, vpnIface) {
		return true
	}
	for _, p := range a.Addrs {
		if addr != "" && p.Addr().String() == addr {
			return true
		}
	}
	return false
}

// vpnCheck: the allow-list (wgconf.Check) against this computer's networks.
func (e *Env) vpnCheck(conf string) error {
	local, err := e.vpnLocalNetworks()
	if err != nil {
		return err
	}
	return wgconf.Check(conf, local)
}

// vpnRoutesConfirmed: the server's routes are remembered the first time (silently for one
// 10.x.0.0/16 network, as IsardVDI's is); anything else, or a change, needs the user's yes, so
// a server that turns hostile later can't quietly take other private networks.
func (e *Env) vpnRoutesConfirmed(conf string) error {
	routes := wgconf.Routes(conf)
	joined := strings.Join(routes, ",")
	known := vpnReadTrim(e.vpnRoutesFile())
	if vpnSameRoutes(known, routes) {
		return nil
	}
	save := func() error { return config.WriteFile(e.vpnRoutesFile(), []byte(joined+"\n")) }
	if known == "" && wgconf.UsualIsard(routes) {
		return save()
	}
	shown := sanitize.Cell(known)
	if !e.terminal() {
		was := shown
		if was == "" {
			was = "none"
		}
		return fmt.Errorf("The VPN routes from the server changed (%s -> %s). Run this in a terminal to confirm.", was, joined)
	}
	if shown != "" {
		e.Notef("The server's VPN routes changed from %s to: %s", shown, joined)
	} else {
		e.Notef("The server's VPN routes to: %s", joined)
	}
	e.Notef("Traffic to these networks will go through IsardVDI.")
	ok, err := e.confirm("Accept them?")
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("VPN config not written.")
	}
	return save()
}

// vpnSameRoutes compares as sets: the bash version wrote them in its locale's sort order.
func vpnSameRoutes(known string, routes []string) bool {
	var k []string
	seen := map[string]bool{}
	for _, r := range strings.Split(known, ",") {
		if r = strings.TrimSpace(r); r != "" && !seen[r] {
			seen[r] = true
			k = append(k, r)
		}
	}
	sort.Strings(k)
	return strings.Join(k, ",") == strings.Join(routes, ",")
}

// vpnMTU is the MTU to write into the config, or 0 to keep the server's (1420). WSL2's NAT
// drops tunnel packets that size allows (pings pass, SSH hangs at the key exchange), so under
// WSL (this program built for Linux, running in WSL) the default is 1280. Native Windows has no
// such NAT: no default there.
func (e *Env) vpnMTU() (int, error) {
	s := e.Getenv("ISARDVDI_VPN_MTU")
	if s == "" && e.goos() == "linux" {
		if b, err := os.ReadFile(vpnOSRelease); err == nil && strings.Contains(strings.ToLower(string(b)), "microsoft") {
			s = "1280"
		}
	}
	return wgconf.ParseMTU(s)
}

// vpnFetch downloads the config, checks it and writes it. reset: the server rotates the
// WireGuard keys first.
func (e *Env) vpnFetch(reset bool) error {
	c, err := e.API()
	if err != nil {
		return err
	}
	if reset {
		if _, err := c.Call("PUT", "/api/v4/item/user/reset-vpn", nil); err != nil {
			return err
		}
	}
	body, err := c.Call("GET", "/api/v4/item/user/get-vpn", nil)
	if err != nil {
		return err
	}
	content := strings.TrimRight(string(body), "\n")
	if !strings.Contains(content, "[Interface]") {
		return errors.New("Unexpected VPN config from server")
	}
	if err := e.vpnCheck(content); err != nil {
		return err
	}
	if err := e.vpnRoutesConfirmed(content); err != nil {
		return err
	}
	mtu, err := e.vpnMTU()
	if err != nil {
		return err
	}
	if mtu > 0 {
		content = strings.TrimRight(wgconf.SetMTU(content, mtu), "\n")
		e.Notef("Using MTU %d in the VPN config (ISARDVDI_VPN_MTU; 0 keeps the server's value).", mtu)
	}
	return config.WriteFile(e.vpnFile(), []byte(content+"\n"))
}

// vpnSavedConf reads the saved config after making it private again. It is checked again before
// any use as root: something may have changed it since it was written.
func (e *Env) vpnSavedConf() (string, error) {
	f := e.vpnFile()
	if _, err := os.Stat(f); err != nil {
		return "", errors.New("No VPN config yet. Run: isardvdi vpn config")
	}
	for _, p := range []string{e.Dir, f} {
		note, err := fsperm.Private(p)
		if err != nil {
			return "", err
		}
		if note != "" {
			e.Notef("%s", note)
		}
	}
	conf := vpnReadTrim(f)
	if err := e.vpnCheck(conf); err != nil {
		return "", err
	}
	if err := e.vpnRoutesConfirmed(conf); err != nil {
		return "", err
	}
	return conf, nil
}

// ---- Who runs the tunnel --------------------------------------------------------------------

// vpnState: Dev is the tunnel's interface when it is up ("" when down); NM the NetworkManager
// connection (uuid) made from the config, up or down; By who runs it or would bring it up:
// wg-quick or networkmanager (Linux), wireguard (Windows), or other (a tool this can't drive).
type vpnState struct {
	Dev, NM, By string
	// Installed (Windows): our tunnel service exists, even stopped. It starts with Windows and
	// reads the config then, so 'vpn down' removes it either way.
	Installed bool
}

// vpnState reads the tunnel's state. It never calls the server and never asks anything (the
// tray asks 'vpn status' each time its menu opens).
func (e *Env) vpnState() (vpnState, error) {
	if e.vpnWindows() {
		return e.vpnStateWindows()
	}
	s := vpnState{By: vpnByWgQuick}
	s.Dev = e.vpnUpIface()
	switch {
	case s.Dev == vpnIface:
	case s.Dev != "":
		if u, ok := e.vpnNMUUID(s.Dev); ok {
			s.NM, s.By = u, vpnByNM
		} else {
			s.By = vpnByOther
		}
	default:
		if u, ok := e.vpnNMUUID(""); ok {
			s.NM, s.By = u, vpnByNM
		}
	}
	return s, nil
}

// vpnConfInUse: the tunnel this program runs needs the saved config (forget must not delete it):
// wg-quick's while it is up; on Windows the tunnel service's while it is installed, since it
// reads the file at every start, also after a reboot.
func (e *Env) vpnConfInUse() (bool, error) {
	if _, err := os.Stat(e.vpnFile()); err != nil {
		return false, nil
	}
	if e.vpnWindows() {
		svc, err := vpnQueryService(vpnWinService)
		if err != nil {
			return false, err
		}
		return svc.Installed && e.vpnWinServiceIsOurs(svc), nil
	}
	s, err := e.vpnState()
	return s.Dev != "" && s.By == vpnByWgQuick, err
}

// vpnUpIface (Linux): the tunnel's interface that is up now, or "".
func (e *Env) vpnUpIface() string {
	for _, dev := range e.vpnTunnelIfaces() {
		if _, err := e.vpnOut("ip", "link", "show", dev); err == nil {
			return dev
		}
	}
	return ""
}

// vpnNMUUID (Linux): the NetworkManager connection of the tunnel: the one active on dev, or
// with dev "" a WireGuard connection holding the saved config's address.
func (e *Env) vpnNMUUID(dev string) (string, bool) {
	if _, err := e.lookPath("nmcli"); err != nil {
		return "", false
	}
	if dev != "" {
		out, err := e.vpnOut("nmcli", "-g", "GENERAL.CON-UUID", "device", "show", dev)
		u := strings.TrimSpace(out)
		return u, err == nil && validate.UUID(u)
	}
	addr := wgconf.Address(vpnReadTrim(e.vpnFile()))
	if !validate.IPv4(addr) {
		return "", false
	}
	want := regexp.MustCompile(`^` + regexp.QuoteMeta(addr) + `(/[0-9]+)?$`)
	list, _ := e.vpnOut("nmcli", "-g", "UUID,TYPE", "connection", "show")
	for _, line := range strings.Split(list, "\n") {
		u, t, _ := strings.Cut(strings.TrimRight(line, "\r"), ":")
		if t != "wireguard" || !validate.UUID(u) {
			continue
		}
		addrs, _ := e.vpnOut("nmcli", "-g", "ipv4.addresses", "connection", "show", "uuid", u)
		for _, a := range strings.FieldsFunc(addrs, func(r rune) bool { return r == ',' || r == '\n' }) {
			if want.MatchString(strings.ReplaceAll(strings.TrimSpace(a), " ", "")) {
				return u, true
			}
		}
	}
	return "", false
}

// vpnNMName: the NetworkManager connection's name, cleaned for the terminal.
func (e *Env) vpnNMName(uuid string) string {
	out, _ := e.vpnOut("nmcli", "-g", "connection.id", "connection", "show", "uuid", uuid)
	first, _, _ := strings.Cut(out, "\n")
	return sanitize.Clean(first)
}

// vpnStateWindows: our tunnel service running = up. A service of that name that doesn't read our
// file is the WireGuard app's (a config imported there under the same name); an adapter holding
// our address under another name is another tool's tunnel.
func (e *Env) vpnStateWindows() (vpnState, error) {
	s := vpnState{By: vpnByWireGuard}
	svc, err := vpnQueryService(vpnWinService)
	if err != nil {
		return s, fmt.Errorf("Could not read the state of the %s service: %v", vpnWinService, err)
	}
	if svc.Installed && !e.vpnWinServiceIsOurs(svc) {
		s.By = vpnByOther
	}
	s.Installed = svc.Installed && s.By == vpnByWireGuard
	if svc.Running || svc.Starting {
		s.Dev = vpnIface
		return s, nil
	}
	addr := wgconf.Address(vpnReadTrim(e.vpnFile()))
	if !validate.IPv4(addr) {
		return s, nil
	}
	ads, err := vpnAdapters()
	if err != nil {
		return s, nil // best effort, as the Linux side
	}
	for _, a := range ads {
		if !a.Up || strings.EqualFold(a.Name, vpnIface) {
			continue
		}
		for _, p := range a.Addrs {
			if p.Addr().String() == addr {
				s.Dev, s.By = sanitize.Cell(a.Name), vpnByOther
				return s, nil
			}
		}
	}
	return s, nil
}

// vpnWinServiceIsOurs: the tunnel service reads our config file (its command line names it).
func (e *Env) vpnWinServiceIsOurs(svc wgwin.Service) bool {
	return svc.Command == "" || strings.Contains(strings.ToLower(svc.Command), strings.ToLower(e.vpnFile()))
}

// ---- Bringing it up or down as root / administrator ----------------------------------------

// vpnNeedTool: the program that runs the tunnel is installed (wg-quick, or wireguard.exe).
func (e *Env) vpnNeedTool() error {
	if e.vpnWindows() {
		_, err := e.vpnWireGuardExe()
		return err
	}
	if _, err := e.lookPath("wg-quick"); err != nil {
		return errors.New("wg-quick not found. Install with: sudo apt install wireguard")
	}
	return nil
}

// vpnRoot brings the tunnel up or down (dir) as root, on the saved config.
func (e *Env) vpnRoot(dir string) error {
	if e.vpnWindows() {
		return e.vpnAdmin(dir)
	}
	// wg-quick runs the config's hooks as root (down too): check the file again first.
	if _, err := e.vpnSavedConf(); err != nil {
		return err
	}
	wg, err := e.lookPath("wg-quick")
	if err != nil {
		return e.vpnNeedTool()
	}
	file := e.vpnFile()
	sudo, sudoErr := e.lookPath("sudo")
	var c *exec.Cmd
	pk := false
	switch {
	case e.terminal() && sudoErr == nil:
		e.Notef("Bringing the VPN %s (sudo may ask for your password) ...", dir)
		c = exec.Command(sudo, wg, dir, file)
		c.Stdin = e.In
	case sudoErr == nil && e.run(exec.Command(sudo, "-n", "true")) == nil:
		c = exec.Command(sudo, "-n", wg, dir, file)
	case e.Getenv("DISPLAY")+e.Getenv("WAYLAND_DISPLAY") != "":
		p, err := e.lookPath("pkexec")
		if err != nil {
			return fmt.Errorf("Bringing the VPN %s needs root: run 'isardvdi vpn %s' in a terminal.", dir, dir)
		}
		c, pk = exec.Command(p, wg, dir, file), true
	default:
		return fmt.Errorf("Bringing the VPN %s needs root: run 'isardvdi vpn %s' in a terminal.", dir, dir)
	}
	c.Stdout, c.Stderr = e.Out, e.Err
	err = e.vpnRunChild(c)
	// pkexec: 126 = the password prompt was dismissed, 127 = not authorized / no prompt.
	if rc := vpnExitCode(err); pk && (rc == 126 || rc == 127) {
		return fmt.Errorf("Bringing the VPN %s needs your password, and none was given (or there is no\n"+
			"password prompt here): nothing was changed. Or run 'isardvdi vpn %s' in a terminal.", dir, dir)
	}
	if err != nil {
		return vpnFailed("wg-quick "+dir, err)
	}
	return nil
}

// vpnWireGuardExe is WireGuard for Windows' wireguard.exe, from the 64-bit Program Files
// (ProgramW6432: a 32-bit build sees the x86 folder as ProgramFiles). Never searched in PATH:
// it runs as administrator.
func (e *Env) vpnWireGuardExe() (string, error) {
	pf := e.Getenv("ProgramW6432")
	if pf == "" {
		pf = e.Getenv("ProgramFiles")
	}
	if pf == "" {
		pf = `C:\Program Files`
	}
	p := strings.TrimRight(pf, `\`) + `\WireGuard\wireguard.exe`
	if _, err := e.lookPath(p); err != nil {
		return "", fmt.Errorf("WireGuard for Windows not found (%s). Install it from https://www.wireguard.com/install/", p)
	}
	return p, nil
}

// vpnWinQuote quotes one argument for a Windows command line (ShellExecute takes one string).
// A path can't hold a double quote on Windows, and ours ends in .conf (no trailing backslash).
func vpnWinQuote(s string) (string, error) {
	if strings.ContainsAny(s, "\"\x00\r\n") || strings.HasSuffix(s, `\`) {
		return "", fmt.Errorf("Unusable path for the VPN config: %s", sanitize.Cell(s))
	}
	return `"` + s + `"`, nil
}

// vpnWinConfSafe: the tunnel service reads the config as SYSTEM at every start, so it must be a
// plain file in a folder of the user's profile (private to the user by default): never a file
// another user could replace (ISARDVDI_CONFIG_DIR may point anywhere).
func (e *Env) vpnWinConfSafe() error {
	home, err := e.home()
	if err != nil {
		return err
	}
	f := e.vpnFile()
	sep := string(filepath.Separator)
	h := strings.ToLower(strings.TrimRight(home, `\/`)) + sep
	if !strings.HasPrefix(strings.ToLower(filepath.Clean(f)), h) || strings.Contains(f, sep+".."+sep) {
		return fmt.Errorf("The VPN config must be in a folder of your user profile (%s), since the tunnel service\n"+
			"reads it as SYSTEM: %s is not. Unset ISARDVDI_CONFIG_DIR, or point it inside your profile.", home, f)
	}
	fi, err := os.Lstat(f)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("Refusing to use %s: it is not a plain file (a link?).", f)
	}
	return nil
}

// vpnAdmin (Windows) installs or uninstalls the tunnel service through wireguard.exe, which
// needs administrator rights: run directly when this process has them, else through the UAC
// prompt (as the Linux side asks through pkexec). wireguard.exe started that way can't be
// waited for, so in both cases the service's state is what says it worked.
func (e *Env) vpnAdmin(dir string) error {
	exe, err := e.vpnWireGuardExe()
	if err != nil {
		return err
	}
	args := []string{"/uninstalltunnelservice", vpnIface}
	if dir == "up" {
		if _, err := e.vpnSavedConf(); err != nil {
			return err
		}
		if err := e.vpnWinConfSafe(); err != nil {
			return err
		}
		args = []string{"/installtunnelservice", e.vpnFile()}
	}
	if vpnIsElevated() {
		c := exec.Command(exe, args...)
		c.Stdout, c.Stderr = e.Out, e.Err // wireguard.exe says why it refused here (else nowhere)
		if err := e.vpnRunChild(c); err != nil {
			return vpnFailed("wireguard.exe "+args[0], err)
		}
	} else {
		q, err := vpnWinQuote(args[1])
		if err != nil {
			return err
		}
		e.Notef("Bringing the VPN %s: Windows asks for administrator rights ...", dir)
		err = vpnRunAs(exe, args[0]+" "+q)
		if errors.Is(err, wgwin.ErrCancelled) {
			return fmt.Errorf("Bringing the VPN %s needs administrator rights, and the Windows prompt was dismissed:\n"+
				"nothing was changed. Or run 'isardvdi vpn %s' in a terminal opened with 'Run as administrator'.", dir, dir)
		}
		if err != nil {
			return fmt.Errorf("Could not run wireguard.exe as administrator: %v\n"+
				"Run 'isardvdi vpn %s' in a terminal opened with 'Run as administrator'.", err, dir)
		}
	}
	return e.vpnWaitService(dir == "up")
}

// vpnWaitService waits for the tunnel service to run (up), or to be fully stopped or gone
// (down): uninstalling doesn't wait for it, and installing again over one still stopping fails.
func (e *Env) vpnWaitService(up bool) error {
	start := e.Now()
	deadline := start.Add(vpnWaitTimeout)
	seen := false // this start seen (starting or running)
	for {
		svc, err := vpnQueryService(vpnWinService)
		seen = seen || (err == nil && (svc.Starting || svc.Running))
		if err == nil && ((up && svc.Running) || (!up && (!svc.Installed || svc.Stopped))) {
			return nil
		}
		// Up, but the service stopped on its own (bad config, driver, address in use): it was
		// started before wireguard.exe returned, so a stop now is a failure, not "not yet".
		if up && err == nil && svc.Installed && svc.Stopped && (seen || e.Now().Sub(start) >= 10*time.Second) {
			return fmt.Errorf("The WireGuard tunnel service started and stopped (code %d). WireGuard shows why in its\n"+
				"own log (the WireGuard app, Log tab). Remove it with 'isardvdi vpn down' (it would try again when Windows starts).",
				svc.ExitCode)
		}
		if !e.Now().Before(deadline) {
			what, then := "start", "Remove it with 'isardvdi vpn down' (it would try again when Windows starts)."
			if !up {
				what, then = "stop", "Try 'isardvdi vpn down' again."
			}
			return fmt.Errorf("The WireGuard tunnel service didn't %s within %d s. WireGuard shows why in its own\n"+
				"message or log (the WireGuard app, Log tab); its state: sc.exe query %s\n%s",
				what, int(vpnWaitTimeout.Seconds()), vpnWinService, then)
		}
		e.sleep(500 * time.Millisecond)
	}
}

// ---- The commands --------------------------------------------------------------------------

// VPN is "vpn status|up|down|config|reload"; with no subcommand, config.
func VPN(e *Env, args []string) error {
	sub := "config"
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "status":
		return vpnStatus(e, args)
	case "up":
		return vpnUp(e, args)
	case "down":
		return vpnDown(e, args)
	case "config":
		return VPNConfig(e, args)
	case "reload", "restart":
		return VPNReload(e, args)
	}
	return errors.New(vpnUsage)
}

func vpnStatus(e *Env, args []string) error {
	asJSON := false
	if len(args) > 0 {
		if args[0] != "--json" {
			return errors.New("Usage: isardvdi vpn status [--json]")
		}
		asJSON = true
	}
	s, err := e.vpnState()
	if err != nil {
		return err
	}
	name := ""
	if s.NM != "" {
		name = e.vpnNMName(s.NM)
	}
	_, statErr := os.Stat(e.vpnFile())
	if asJSON {
		enc := json.NewEncoder(e.Out)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return enc.Encode(struct {
			Configured bool   `json:"configured"`
			File       string `json:"file"`
			Up         bool   `json:"up"`
			Interface  string `json:"interface"`
			By         string `json:"by"`
			Connection string `json:"connection"`
		}{statErr == nil, e.vpnFile(), s.Dev != "", s.Dev, s.By, name})
	}
	nm := ""
	if name != "" {
		nm = fmt.Sprintf("NetworkManager connection \"%s\"", name)
	}
	switch {
	case s.Dev != "" && nm != "":
		fmt.Fprintf(e.Out, "VPN: up (%s, %s)\n", s.Dev, nm)
	case s.Dev != "" && s.By == vpnByOther && e.vpnWindows():
		fmt.Fprintf(e.Out, "VPN: up (%s, not run by this program: the WireGuard app or another tool)\n", s.Dev)
	case s.Dev != "":
		fmt.Fprintf(e.Out, "VPN: up (%s)\n", s.Dev)
	case nm != "":
		fmt.Fprintf(e.Out, "VPN: down (%s)\n", nm)
	default:
		fmt.Fprintln(e.Out, "VPN: down")
	}
	if statErr == nil {
		fmt.Fprintf(e.Out, "Config: %s\n", e.vpnFile())
	} else {
		fmt.Fprintln(e.Out, "No config yet. Run: isardvdi vpn config")
	}
	return nil
}

// vpnWinAppErr: on Windows, a tunnel service of our name that the WireGuard app runs.
func vpnWinAppErr() error {
	return fmt.Errorf("The WireGuard app has its own tunnel \"%s\" (its own copy of the config): use it there, or\n"+
		"delete it there first so this program can run its own.", vpnIface)
}

func vpnUp(e *Env, args []string) error {
	if len(args) > 0 {
		return errors.New("Usage: isardvdi vpn up")
	}
	s, err := e.vpnState()
	if err != nil {
		return err
	}
	if s.Dev != "" {
		fmt.Fprintf(e.Out, "The VPN is already up (%s).\n", s.Dev)
		return nil
	}
	if s.By == vpnByNM {
		// NetworkManager's connection uses its own copy of the config; the user may bring it up.
		if err := e.vpnNMCLI("up", s.NM); err != nil {
			return fmt.Errorf("NetworkManager couldn't bring up its connection \"%s\".", e.vpnNMName(s.NM))
		}
		fmt.Fprintf(e.Out, "The VPN is up (NetworkManager connection \"%s\").\n", e.vpnNMName(s.NM))
		return nil
	}
	if s.By == vpnByOther {
		return vpnWinAppErr()
	}
	if err := e.vpnNeedTool(); err != nil {
		return err
	}
	if _, err := os.Stat(e.vpnFile()); err != nil {
		if err := e.vpnFetch(false); err != nil {
			return err
		}
		fmt.Fprintf(e.Out, "Wrote %s\n", e.vpnFile())
	}
	if err := e.vpnRoot("up"); err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "The VPN is up (%s).\n", vpnIface)
	return nil
}

// vpnNMCLI brings a NetworkManager connection up or down (no root needed).
func (e *Env) vpnNMCLI(dir, uuid string) error {
	p, err := e.lookPath("nmcli")
	if err != nil {
		return err
	}
	c := exec.Command(p, "connection", dir, "uuid", uuid)
	c.Stderr = e.Err
	return e.vpnRunChild(c)
}

func vpnDown(e *Env, args []string) error {
	if len(args) > 0 {
		return errors.New("Usage: isardvdi vpn down")
	}
	s, err := e.vpnState()
	if err != nil {
		return err
	}
	if s.Dev == "" && s.Installed {
		// Windows: our service is installed but not running (it failed to start, or someone
		// stopped it): remove it, or it starts again with Windows.
		if err := e.vpnRoot("down"); err != nil {
			return err
		}
		fmt.Fprintln(e.Out, "The VPN is down (removed its stopped tunnel service).")
		return nil
	}
	if s.Dev == "" {
		fmt.Fprintln(e.Out, "The VPN is already down.")
		return nil
	}
	switch s.By {
	case vpnByNM:
		if err := e.vpnNMCLI("down", s.NM); err != nil {
			return fmt.Errorf("NetworkManager couldn't bring down its connection \"%s\".", e.vpnNMName(s.NM))
		}
		fmt.Fprintf(e.Out, "The VPN is down (NetworkManager connection \"%s\").\n", e.vpnNMName(s.NM))
	case e.vpnOurs():
		if err := e.vpnRoot("down"); err != nil {
			return err
		}
		fmt.Fprintln(e.Out, "The VPN is down.")
	default:
		return fmt.Errorf("The tunnel (%s) was brought up by another tool: bring it down there.", s.Dev)
	}
	return nil
}

// VPNConfig is "vpn config [--apply]" (also "vpn-config"): download the config (same keys).
// --apply also restarts a tunnel this program runs when the config changed.
func VPNConfig(e *Env, args []string) error {
	apply := false
	if len(args) > 0 {
		if args[0] != "--apply" {
			return errors.New("Usage: isardvdi vpn config [--apply]")
		}
		apply = true
	}
	before := vpnReadTrim(e.vpnFile())
	if err := e.vpnFetch(false); err != nil {
		return err
	}
	s, err := e.vpnState()
	if err != nil {
		return err
	}
	file := e.vpnFile()
	if vpnReadTrim(file) == before {
		fmt.Fprintf(e.Out, "The VPN config is up to date: %s\n", file)
		if s.Dev == "" {
			fmt.Fprintln(e.Out, "To bring the tunnel up: isardvdi vpn up")
		}
		return nil
	}
	fmt.Fprintf(e.Out, "Wrote %s\n", file)
	switch {
	case s.Dev == "":
		if s.By == vpnByNM {
			fmt.Fprintf(e.Out, "NetworkManager's connection \"%s\" keeps its own copy of the config.\n", e.vpnNMName(s.NM))
		} else if s.By == vpnByOther {
			fmt.Fprintf(e.Out, "The WireGuard app's tunnel \"%s\" keeps its own copy of the config.\n", vpnIface)
		}
		fmt.Fprintln(e.Out, "To bring the tunnel up: isardvdi vpn up")
	case s.By == e.vpnOurs() && apply:
		if err := e.vpnRoot("down"); err != nil {
			return err
		}
		if err := e.vpnRoot("up"); err != nil {
			return err
		}
		fmt.Fprintln(e.Out, "Restarted the tunnel with it.")
	case s.By == e.vpnOurs():
		fmt.Fprintln(e.Out, "The tunnel is still up with the old one. Restart it: isardvdi vpn down && isardvdi vpn up")
	default:
		fmt.Fprintf(e.Out, "The tunnel (%s) is another tool's, with its own copy of the config: update it there.\n", s.Dev)
		if s.By == vpnByNM {
			fmt.Fprintf(e.Out, "    nmcli connection delete uuid %s && nmcli connection import type wireguard file %s\n", s.NM, file)
		}
	}
	return nil
}

// VPNReload is "vpn reload" (also vpn-reload, vpn-restart): rotate the keys on the server,
// download the new config and restart the tunnel. Arguments are ignored, as in the bash version.
func VPNReload(e *Env, args []string) error {
	if err := e.vpnNeedTool(); err != nil {
		return err
	}
	s, err := e.vpnState()
	if err != nil {
		return err
	}
	// New keys stop a tunnel that keeps its own copy of the config.
	if s.By != e.vpnOurs() {
		who := "NetworkManager's or another tool's"
		if e.vpnWindows() {
			who = "the WireGuard app's or another tool's"
		}
		return fmt.Errorf("The tunnel is %s, with its own copy of the\n"+
			"config: new keys would stop it. Use 'isardvdi vpn config' (same keys), or bring that tunnel\n"+
			"down and delete it first.", who)
	}
	if err := e.vpnFetch(true); err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "Refreshed %s\n", e.vpnFile())
	if s.Dev != "" {
		if err := e.vpnRoot("down"); err != nil {
			return err
		}
	}
	if err := e.vpnRoot("up"); err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "OK. Tunnel '%s' is up with fresh keys.\n", vpnIface)
	return nil
}

func init() {
	// Not NoHooks: up/config/reload need the API key renewal. The hooks themselves skip
	// "vpn status" (args[0] == "status"), which the tray asks each time its menu opens.
	register(Spec{Name: "vpn", Order: HelpOrder("vpn"), Run: VPN,
		Help: `vpn status [--json] | up | down | config [--apply] | reload
    status: is the tunnel up, and who runs it (Linux: wg-quick, or a NetworkManager
    connection made from the same config; Windows: WireGuard for Windows' tunnel service).
    up | down: bring the tunnel up or down. Linux: NetworkManager's through nmcli, else
    wg-quick on the saved config, checked again first, as root (sudo in a terminal, else the
    desktop's password prompt). Windows: wireguard.exe installs or removes the tunnel service
    (administrator rights: Windows asks); it starts with Windows until 'vpn down'. Up
    downloads the config if needed.
    config [--apply]: download the WireGuard config (same keys) to isard-vpn.conf in the
    settings folder (also: vpn-config). --apply restarts the tunnel when it changed.
    reload: rotate keys server-side, refresh the config and restart the tunnel (also:
    vpn-reload). Refused for a tunnel another tool runs: new keys would stop it.
    With no subcommand: config. ISARDVDI_VPN_MTU=1280-1500 sets the MTU (0: the server's).`})
	register(Spec{Name: "vpn-config", Order: HelpOrder("vpn-config"), Run: VPNConfig,
		Help: `vpn-config [--apply]
    Same as 'vpn config'.`})
	register(Spec{Name: "vpn-reload", Aliases: []string{"vpn-restart"}, Order: HelpOrder("vpn-reload"), Run: VPNReload,
		Help: `vpn-reload
    Same as 'vpn reload'.`})
}
