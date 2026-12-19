//go:build !windows

// Package clipboard puts a secret on the Windows clipboard the way password managers do: out of
// clipboard history (Win+V) and cloud clipboard sync, and emptied later only if it still holds
// that value. Other systems: the commands package uses bash's Qt helper (Linux) instead.
package clipboard

import (
	"errors"
	"os/exec"
	"syscall"
)

var errUnsupported = errors.New("no native clipboard support on this system")

// Set is Windows only.
func Set(string) (uint32, error) { return 0, errUnsupported }

// ClearIf is Windows only.
func ClearIf(uint32) (bool, error) { return false, errUnsupported }

// Detach makes c run on its own: a new session, so closing this terminal doesn't stop it.
func Detach(c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }

// Supported: this system has a clipboard this package can use.
const Supported = false
