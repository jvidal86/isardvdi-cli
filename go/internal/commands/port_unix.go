//go:build !windows

package commands

import (
	"errors"
	"os"
)

// portDenied: listening was refused for lack of rights (EACCES: a port below 1024).
func portDenied(err error) bool { return errors.Is(err, os.ErrPermission) }
