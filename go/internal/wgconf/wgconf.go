// Package wgconf checks and edits the WireGuard config the IsardVDI portal sends (the bash
// version's check_vpn_conf, vpn_nets_ok, cidr_int, set_vpn_mtu and the routes of
// vpn_routes_confirmed). Pure text work: the networks this computer is on come from the caller.
//
// Why it matters: wg-quick (Linux, as root) and the WireGuard tunnel service (Windows, as
// SYSTEM) apply the file. wg-quick runs its PreUp/PostUp/... lines as root shell commands, and
// any AllowedIPs/Address line moves traffic into the tunnel. So only the settings IsardVDI puts
// in a user's config are accepted, and its networks must be small private ones that don't cover
// the networks this computer is on.
package wgconf

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// ws is bash's [[:space:]] (the C/UTF-8 locale's: space, \t, \n, \v, \f, \r). Go's \s has no \v.
const ws = `[ \t\n\v\f\r]`

var (
	sectionRe = regexp.MustCompile(`^` + ws + `*\[(Interface|Peer)\]` + ws + `*$`)
	blankRe   = regexp.MustCompile(`^` + ws + `*$`)
	keyRe     = regexp.MustCompile(`^` + ws + `*([A-Za-z]+)` + ws + `*=`)
	cidrRe    = regexp.MustCompile(`^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})(/([0-9]|[12][0-9]|3[0-2]))?$`)
	allowedRe = regexp.MustCompile(`^` + ws + `*AllowedIPs` + ws + `*=`)
	addressRe = regexp.MustCompile(`^` + ws + `*Address` + ws + `*=` + ws + `*([0-9.]*)`)
	anySecRe  = regexp.MustCompile(`^` + ws + `*\[`)
	ifaceRe   = regexp.MustCompile(`^` + ws + `*\[Interface\]`)
	mtuRe     = regexp.MustCompile(`^` + ws + `*MTU` + ws + `*=`)
	isardRe   = regexp.MustCompile(`^10\.[0-9]{1,3}\.0\.0/16$`)
	spaceRepl = strings.NewReplacer(" ", "", "\t", "", "\n", "", "\v", "", "\f", "", "\r", "")
)

// Net is an IPv4 network: address (as an integer) and prefix length.
type Net struct {
	IP     uint32
	Prefix int
}

// ParseNet reads A.B.C.D[/P] in canonical form (octets 0-255 without leading zeros, prefix
// 0-32); defPrefix is the prefix when there is none (bash: cidr_int).
func ParseNet(s string, defPrefix int) (Net, bool) {
	m := cidrRe.FindStringSubmatch(s)
	if m == nil {
		return Net{}, false
	}
	var ip uint32
	for _, o := range m[1:5] {
		n, _ := strconv.Atoi(o)
		if n > 255 {
			return Net{}, false
		}
		ip = ip<<8 | uint32(n)
	}
	p := defPrefix
	if m[6] != "" {
		p, _ = strconv.Atoi(m[6])
	}
	return Net{ip, p}, true
}

// Overlap: do the two networks share an address?
func Overlap(a, b Net) bool {
	m := min(a.Prefix, b.Prefix)
	var mask uint32
	if m > 0 {
		mask = ^uint32(0) << (32 - m)
	}
	return a.IP&mask == b.IP&mask
}

var private = []Net{{10 << 24, 8}, {172<<24 | 16<<16, 12}, {192<<24 | 168<<16, 16}}

// NetsOK: every network of the comma-separated list is a private IPv4 network (10/8,
// 172.16/12, 192.168/16) of /16 or smaller that doesn't overlap any of local (networks or
// addresses this computer is on; entries that aren't IPv4 are ignored). Anything else would let
// the server take traffic that isn't meant for IsardVDI: a disguised default route
// (0.0.0.0/1 + 128.0.0.0/1), the home router or the LAN's DNS server (a /32).
func NetsOK(list string, defPrefix int, local []string) bool {
	nets := strings.Split(list, ",")
	// bash's 'IFS=, read -ra' drops one empty field at the end ("a," is one network).
	if nets[len(nets)-1] == "" {
		nets = nets[:len(nets)-1]
	}
	if len(nets) == 0 {
		return false
	}
	var lans []Net
	for _, l := range local {
		if n, ok := ParseNet(l, 32); ok {
			lans = append(lans, n)
		}
	}
	for _, s := range nets {
		n, ok := ParseNet(spaceRepl.Replace(s), defPrefix)
		if !ok || n.Prefix < 16 {
			return false
		}
		if !Overlap(n, private[0]) && !Overlap(n, private[1]) && !Overlap(n, private[2]) {
			return false
		}
		for _, l := range lans {
			if Overlap(n, l) {
				return false
			}
		}
	}
	return true
}

// lines splits the config into lines, each with its comment (from the first #) removed.
func lines(conf string) []string {
	out := strings.Split(conf, "\n")
	for i, l := range out {
		if j := strings.IndexByte(l, '#'); j >= 0 {
			out[i] = l[:j]
		}
	}
	return out
}

// Check accepts only the settings IsardVDI puts in a user's config, with networks NetsOK
// accepts against local. The error lists what was refused (bash: check_vpn_conf).
func Check(conf string, local []string) error {
	var bad []string
	for _, line := range lines(conf) {
		if blankRe.MatchString(line) || sectionRe.MatchString(line) {
			continue
		}
		key := "?"
		if m := keyRe.FindStringSubmatch(line); m != nil {
			key = m[1]
		}
		_, val, _ := strings.Cut(line, "=")
		switch key {
		case "PrivateKey", "MTU", "PublicKey", "PresharedKey", "Endpoint", "PersistentKeepalive":
		case "Address", "AllowedIPs":
			if !NetsOK(val, 32, local) {
				bad = append(bad, key+"(see-below)")
			}
		default:
			bad = append(bad, key) // [A-Za-z]+ or "?": nothing to clean
		}
	}
	if len(bad) == 0 {
		return nil
	}
	return fmt.Errorf("Refusing the VPN config from the server: unexpected setting(s): %s\n"+
		"(wg-quick or the WireGuard service would apply them as root). Networks must be private IPv4 networks of /16 or smaller\n"+
		"that don't overlap the networks this computer is on. Nothing was written.", strings.Join(bad, " "))
}

// Routes are the networks of every AllowedIPs line of every [Peer], sorted and without
// repeats (what vpn-routes remembers).
func Routes(conf string) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range lines(conf) {
		loc := allowedRe.FindStringIndex(line)
		if loc == nil {
			continue
		}
		for _, n := range strings.Split(line[loc[1]:], ",") {
			n = spaceRepl.Replace(n)
			if n != "" && !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	sort.Strings(out)
	return out
}

// UsualIsard: the routes of IsardVDI's usual config, one 10.x.0.0/16 network, which is
// remembered without asking the first time.
func UsualIsard(routes []string) bool { return len(routes) == 1 && isardRe.MatchString(routes[0]) }

// Address is the tunnel address of the first Address line (without prefix), or "".
func Address(conf string) string {
	for _, line := range strings.Split(conf, "\n") {
		if m := addressRe.FindStringSubmatch(line); m != nil {
			return m[1]
		}
	}
	return ""
}

// SetMTU puts "MTU = mtu" in [Interface], replacing the server's line (bash: set_vpn_mtu's awk).
// The result ends with one newline.
func SetMTU(conf string, mtu int) string {
	var b strings.Builder
	put := func(s string) { b.WriteString(s); b.WriteByte('\n') }
	line := "MTU = " + strconv.Itoa(mtu)
	iface, done := false, false
	for _, l := range strings.Split(strings.TrimSuffix(conf, "\n"), "\n") {
		if anySecRe.MatchString(l) {
			if iface && !done {
				put(line)
				done = true
			}
			iface = ifaceRe.MatchString(l)
		}
		if iface && mtuRe.MatchString(l) {
			if !done {
				put(line)
				done = true
			}
			continue
		}
		put(l)
	}
	if iface && !done {
		put(line)
	}
	return b.String()
}

// ParseMTU checks ISARDVDI_VPN_MTU: 0 or "" mean the server's value (0 returned), else 1280-1500.
func ParseMTU(s string) (int, error) {
	if s == "" || s == "0" {
		return 0, nil
	}
	if ok, _ := regexp.MatchString(`^[0-9]{4}$`, s); ok {
		if n, _ := strconv.Atoi(s); n >= 1280 && n <= 1500 {
			return n, nil
		}
	}
	return 0, fmt.Errorf("ISARDVDI_VPN_MTU must be 1280-1500, or 0 for the server's value")
}
