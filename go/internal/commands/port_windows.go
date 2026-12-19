package commands

import (
	"errors"
	"syscall"
)

// portDenied: listening was refused (WSAEACCES): the port is in a range Windows reserved.
func portDenied(err error) bool {
	var en syscall.Errno
	return errors.As(err, &en) && en == 10013
}
