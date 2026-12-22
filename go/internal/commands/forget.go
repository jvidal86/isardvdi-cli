package commands

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/jvidal86/isardvdi-cli/internal/auth"
	"github.com/jvidal86/isardvdi-cli/internal/config"
)

const (
	vpnFileName    = "isard-vpn.conf" // the WireGuard config (bash: VPN_FILE)
	webSessionName = "web-session"    // a web session pushed from the other computer
	bashProfileDir = "browser-profile"
)

// ifaceUp: a network interface of that name exists (tests replace it).
var ifaceUp = func(name string) bool {
	_, err := net.InterfaceByName(name)
	return err == nil
}

// Forget removes every secret this tool keeps on this computer, e.g. before leaving a shared
// one: the API key (and the server's record of it), the cached token, the VPN config, a
// received web session and the saved Microsoft sign-in. The settings file stays.
func Forget(e *Env, args []string) error {
	if len(args) != 0 {
		return errors.New("Usage: isardvdi forget")
	}
	vpnFile := filepath.Join(e.Dir, vpnFileName)
	// Only wg-quick's tunnel needs the file to come down (NetworkManager keeps its own copy,
	// under another interface name). On Windows the tunnel service reads it at every start, so
	// it is needed for as long as the service is installed (vpnConfInUse).
	if e.goos() == "windows" {
		if used, err := e.vpnConfInUse(); err != nil || used {
			return fmt.Errorf("The VPN tunnel service uses %s. First run: isardvdi vpn down", vpnFile)
		}
	} else if _, err := os.Stat(vpnFile); err == nil && ifaceUp(vpnIface) {
		return fmt.Errorf("The VPN tunnel is up and needs %s to come down. First run: isardvdi vpn down", vpnFile)
	}
	if e.Store().Exists(auth.APIKeyName) {
		if err := apikeyRevoke(e); err != nil {
			return err
		}
	}
	e.Store().Clear(auth.TokenName)
	gone := []string{vpnFile, filepath.Join(e.Dir, renewStampName), filepath.Join(e.Dir, webSessionName),
		filepath.Join(e.Dir, "ntfy.conf"),  // the phone's secret topic (and token)
		filepath.Join(e.Dir, ssoDebugName)} // a sign-in screenshot: may show the account
	// Console/viewer files hold one-time passwords: the ones 'viewer' left (console deletes its own).
	for _, d := range []string{e.Dir, e.secretRuntimeDir()} {
		vv, _ := filepath.Glob(filepath.Join(d, "isard-*.vv"))
		gone = append(gone, vv...)
	}
	for _, f := range gone {
		if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	// The Microsoft sign-in: this build's profile and the bash version's.
	for _, d := range []string{ProfileDir(e.Dir), filepath.Join(e.Dir, bashProfileDir)} {
		if err := os.RemoveAll(d); err != nil {
			return fmt.Errorf("Could not delete the saved sign-in %s: %v", d, err)
		}
	}
	fmt.Fprintln(e.Out, "Removed the cached token, the VPN config and the saved Microsoft sign-in.")
	fmt.Fprintf(e.Out, "Kept %s (URL and account name only).\n", config.File(e.Dir))
	if b, err := os.ReadFile(filepath.Join(e.Dir, "schedules.json")); err == nil && len(strings.TrimSpace(string(b))) > 2 {
		fmt.Fprintln(e.Out, "Your class schedules are kept (they hold no secret, and stop working without a key):\n    isardvdi schedule list / isardvdi schedule remove NAME")
	}
	return nil
}

func init() {
	register(Spec{Name: "forget", Order: HelpOrder("forget"), Run: Forget, NoHooks: true,
		Help: `forget
    Delete every secret stored on this computer (API key, token, VPN config, saved
    Microsoft sign-in). Use it before leaving a shared computer.`})
}
