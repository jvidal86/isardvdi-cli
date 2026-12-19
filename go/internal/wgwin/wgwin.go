// Package wgwin is what the VPN commands need from Windows itself: is this process elevated,
// run one program elevated (the UAC prompt), the state of a WireGuard tunnel service, and the
// networks this computer is on. The decisions live in internal/commands (tested on Linux with
// fakes); this package only calls the Windows APIs. On other systems every call fails.
package wgwin

import (
	"errors"
	"net/netip"
)

// ErrNotWindows: called on another system.
var ErrNotWindows = errors.New("only on Windows")

// ErrCancelled: the user said no to the UAC prompt.
var ErrCancelled = errors.New("the administrator prompt was dismissed")

// Service is a Windows service's state.
type Service struct {
	Installed bool   // false too while it is being deleted (it won't start again)
	Running   bool   // running: started (WireGuard's service says so once the tunnel is set up)
	Starting  bool   // start pending: still reading the config and creating the adapter
	ExitCode  uint32 // when stopped: why (the service's own code if it gave one, else Windows')
	Stopped   bool   // fully stopped (not stopping): a new one of that name can be installed
	Command   string // its command line (the tunnel service's names its config file); "" if unknown
}

// Adapter is one network adapter with its IPv4 settings.
type Adapter struct {
	Name     string         // the friendly name (a WireGuard tunnel's is the tunnel name)
	Up       bool           // operational status up
	Addrs    []netip.Prefix // its addresses with their on-link prefix (the networks it is on)
	Gateways []netip.Addr
	DNS      []netip.Addr
}
