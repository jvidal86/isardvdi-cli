//go:build !windows

package tty

import (
	"os"

	"golang.org/x/term"
)

func open() (in, out *os.File, err error) {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	g, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0)
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, g, nil
}

func readPassword(in *os.File) ([]byte, error) { return term.ReadPassword(int(in.Fd())) }
