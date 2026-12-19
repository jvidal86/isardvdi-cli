//go:build !windows

package wgwin

// IsElevated: never on other systems.
func IsElevated() bool { return false }

// RunAs fails on other systems.
func RunAs(file, params string) error { return ErrNotWindows }

// QueryService fails on other systems.
func QueryService(name string) (Service, error) { return Service{}, ErrNotWindows }

// Adapters fails on other systems.
func Adapters() ([]Adapter, error) { return nil, ErrNotWindows }
