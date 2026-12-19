package commands

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/windows"
)

// checkHelper: there are no Python helpers on Windows (qrWindow never gets here).
func checkHelper(string) error { return errors.New("no helpers on Windows") }

// enableVT turns on the console's escape-sequence processing (the alternate screen and the
// colours of the QR code; Windows 10 1809 and later) and returns what puts it back.
func enableVT(w io.Writer) func() {
	f, ok := w.(*os.File)
	if !ok {
		return func() {}
	}
	h := windows.Handle(f.Fd())
	var mode uint32
	if windows.GetConsoleMode(h, &mode) != nil {
		return func() {}
	}
	if windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING|windows.ENABLE_PROCESSED_OUTPUT) != nil {
		return func() {}
	}
	return func() { windows.SetConsoleMode(h, mode) }
}
