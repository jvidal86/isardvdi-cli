//go:build windows

package wgwin

import (
	"errors"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// IsElevated: the process has administrator rights (an elevated UAC token).
func IsElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// RunAs starts file with params elevated, through the UAC prompt, without a window. It returns
// once the program has started (ShellExecute gives no process to wait for): the caller checks
// the result. params must already be quoted for the program's command line.
func RunAs(file, params string) error {
	verb, _ := windows.UTF16PtrFromString("runas")
	f, err := windows.UTF16PtrFromString(file)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(params)
	if err != nil {
		return err
	}
	err = windows.ShellExecute(0, verb, f, p, nil, windows.SW_HIDE)
	if errors.Is(err, windows.ERROR_CANCELLED) {
		return ErrCancelled
	}
	return err
}

// QueryService reads a service's state with the rights any user has (SC_MANAGER_CONNECT,
// SERVICE_QUERY_STATUS and _CONFIG): svc/mgr.Connect asks for all rights, which needs an
// administrator. A missing service is Installed=false, not an error.
func QueryService(name string) (Service, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return Service{}, err
	}
	defer windows.CloseServiceHandle(m)
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return Service{}, err
	}
	h, err := windows.OpenService(m, n, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) || errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return Service{}, nil
	}
	if err != nil {
		return Service{}, err
	}
	defer windows.CloseServiceHandle(h)
	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(h, &st); err != nil {
		return Service{}, err
	}
	s := Service{Installed: true,
		Running:  st.CurrentState == windows.SERVICE_RUNNING,
		Starting: st.CurrentState == windows.SERVICE_START_PENDING,
		Stopped:  st.CurrentState == windows.SERVICE_STOPPED,
		ExitCode: st.Win32ExitCode}
	if st.Win32ExitCode == uint32(windows.ERROR_SERVICE_SPECIFIC_ERROR) {
		s.ExitCode = st.ServiceSpecificExitCode
	}
	var need uint32
	_ = windows.QueryServiceConfig(h, nil, 0, &need)
	if need > 0 {
		buf := make([]byte, need)
		cfg := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0]))
		if windows.QueryServiceConfig(h, cfg, need, &need) == nil {
			s.Command = windows.UTF16PtrToString(cfg.BinaryPathName)
		}
	}
	return s, nil
}

// Adapters lists the IPv4 adapters with their addresses, gateways and DNS servers.
func Adapters() ([]Adapter, error) {
	size := uint32(16 << 10)
	for range 5 {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_INET,
			windows.GAA_FLAG_INCLUDE_GATEWAYS|windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST,
			0, first, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var out []Adapter
		for a := first; a != nil; a = a.Next {
			ad := Adapter{Name: windows.UTF16PtrToString(a.FriendlyName), Up: a.OperStatus == windows.IfOperStatusUp}
			for u := a.FirstUnicastAddress; u != nil; u = u.Next {
				if ip, ok := addr(u.Address); ok {
					if p, err := ip.Prefix(int(u.OnLinkPrefixLength)); err == nil {
						ad.Addrs = append(ad.Addrs, netip.PrefixFrom(ip, p.Bits()))
					}
				}
			}
			for g := a.FirstGatewayAddress; g != nil; g = g.Next {
				if ip, ok := addr(g.Address); ok {
					ad.Gateways = append(ad.Gateways, ip)
				}
			}
			for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
				if ip, ok := addr(d.Address); ok {
					ad.DNS = append(ad.DNS, ip)
				}
			}
			out = append(out, ad)
		}
		return out, nil
	}
	return nil, errors.New("GetAdaptersAddresses: the adapter list keeps growing")
}

func addr(s windows.SocketAddress) (netip.Addr, bool) {
	if s.Sockaddr == nil {
		return netip.Addr{}, false
	}
	a, ok := netip.AddrFromSlice(s.IP())
	if !ok {
		return netip.Addr{}, false
	}
	a = a.Unmap()
	return a, a.Is4()
}
