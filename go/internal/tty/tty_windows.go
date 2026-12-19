//go:build windows

package tty

import (
	"os"

	"golang.org/x/term"
)

// The console itself, whatever stdin and stdout are.
func open() (in, out *os.File, err error) {
	f, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	g, err := os.OpenFile("CONOUT$", os.O_RDWR, 0) // read too: GetConsoleMode needs it
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, g, nil
}

func readPassword(in *os.File) ([]byte, error) { return term.ReadPassword(int(in.Fd())) }
