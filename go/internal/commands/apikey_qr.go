package commands

// 'apikey qr': the key as a QR code for the mIsardVDI phone app (its "Scan QR code" button), so
// nobody has to type or paste 500+ characters. Drawn on the terminal's alternate screen and
// wiped on Enter, so it stays in no scrollback. Never in a file, never on a command line.

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/term"
	"rsc.io/qr"

	"github.com/jvidal86/isardvdi-cli/internal/auth"
	"github.com/jvidal86/isardvdi-cli/internal/tty"
)

const (
	altScreenOn  = "\x1b[?1049h\x1b[H\x1b[2J" // alternate screen, cleared: gone once it is left
	altScreenOff = "\x1b[?1049l"
	qrMargin     = 2 // modules of quiet zone around the code on the terminal (qrencode -m 2)
)

// errInterrupted: Ctrl-C while the code was on the screen.
var errInterrupted = errors.New("interrupted")

// qrTerminal: stdin and stdout are a terminal (tests replace it).
var qrTerminal = func(e *Env) bool {
	in, ok1 := e.In.(*os.File)
	out, ok2 := e.Out.(*os.File)
	return ok1 && ok2 && term.IsTerminal(int(in.Fd())) && term.IsTerminal(int(out.Fd()))
}

// termSize is the terminal's columns and rows (tests replace it).
var termSize = func(e *Env) (int, int) {
	if f, ok := e.Out.(*os.File); ok {
		if w, h, err := term.GetSize(int(f.Fd())); err == nil {
			return w, h
		}
	}
	return 80, 24
}

// waitEnter shows prompt and waits for Enter on the terminal; errInterrupted on Ctrl-C (tests
// replace it). The line is read with echo on, so nothing is left to restore if Ctrl-C ends it.
var waitEnter = func(prompt string) error {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	done := make(chan struct{})
	go func() { tty.ReadLine(prompt, false); close(done) }()
	select {
	case <-sig:
		return errInterrupted
	case <-done:
		return nil
	}
}

// qrLines draws the code with half blocks: one text line per two module rows, light modules in
// white on black (explicit colours: it scans on light and dark terminal themes alike).
func qrLines(code *qr.Code, margin int) []string {
	n := code.Size
	w := n + 2*margin
	light := func(x, y int) bool {
		x, y = x-margin, y-margin
		return x < 0 || y < 0 || x >= n || y >= n || !code.Black(x, y)
	}
	var lines []string
	for y := 0; y < w; y += 2 {
		var b strings.Builder
		b.WriteString("\x1b[40;37m")
		for x := 0; x < w; x++ {
			top, bottom := light(x, y), y+1 >= w || light(x, y+1)
			switch {
			case top && bottom:
				b.WriteString("█")
			case top:
				b.WriteString("▀")
			case bottom:
				b.WriteString("▄")
			default:
				b.WriteString(" ")
			}
		}
		b.WriteString("\x1b[0m")
		lines = append(lines, b.String())
	}
	return lines
}

// qrPNG is the code as a PNG image in memory (for the window), scale pixels per module.
func qrPNG(code *qr.Code, scale, margin int) []byte {
	side := (code.Size + 2*margin) * scale
	img := image.NewGray(image.Rect(0, 0, side, side))
	for y := 0; y < side; y++ {
		for x := 0; x < side; x++ {
			mx, my := x/scale-margin, y/scale-margin
			c := color.Gray{Y: 255}
			if mx >= 0 && my >= 0 && mx < code.Size && my < code.Size && code.Black(mx, my) {
				c = color.Gray{Y: 0}
			}
			img.SetGray(x, y, c)
		}
	}
	var buf bytes.Buffer
	png.Encode(&buf, img)
	return buf.Bytes()
}

var errNoWindow = errors.New("Can't open a window here (no desktop, or no PyQt6/PySide6/PyQt5).")

// qrHelper is bash's window helper (lib/secret_qr.py, installed next to sso_login.py).
func qrHelper(e *Env) (string, error) {
	h := e.Getenv("ISARDVDI_SSO_HELPER")
	if h == "" {
		data := e.Getenv("XDG_DATA_HOME")
		if data == "" {
			home, err := e.home()
			if err != nil {
				return "", err
			}
			data = filepath.Join(home, ".local", "share")
		}
		h = filepath.Join(data, "isardvdi-cli", "sso_login.py")
	}
	return filepath.Join(filepath.Dir(h), "secret_qr.py"), nil
}

// qrWindow shows the code in a window until a key or a click: on Linux through bash's Qt
// helper (the image goes on its stdin, never to disk). Windows has no such helper.
func qrWindow(e *Env, code *qr.Code) error {
	if e.goos() == "windows" {
		return errors.New("'apikey qr --window' is not available on Windows: make the terminal bigger\n(or the font smaller, Ctrl+-) and run 'isardvdi apikey qr'.")
	}
	helper, err := qrHelper(e)
	if err != nil {
		return errNoWindow
	}
	if _, err := os.Stat(helper); err != nil {
		return errNoWindow
	}
	if err := checkHelper(helper); err != nil {
		return err
	}
	py, err := e.lookPath("python3")
	if err != nil {
		return errNoWindow
	}
	c := exec.Command(py, "-I", helper, "--caption", "Scan with mIsardVDI (Scan QR code), then press any key here")
	c.Stdin, c.Stdout, c.Stderr = bytes.NewReader(qrPNG(code, 8, 4)), e.Err, e.Err
	if e.run(c) != nil {
		return errNoWindow
	}
	return nil
}

func apikeyQR(e *Env, args []string) error {
	window := len(args) == 1 && args[0] == "--window"
	if len(args) > 1 || (len(args) == 1 && !window) {
		return errors.New("Usage: isardvdi apikey qr [--window]")
	}
	if !e.Store().Exists(auth.APIKeyName) {
		return errors.New("No API key on this computer. Create one with: " + createFromHint)
	}
	if !qrTerminal(e) {
		return errors.New("'apikey qr' shows the key on the screen; run it in a terminal.")
	}
	if apikeyExpired(e) {
		return errors.New("The API key has expired. Create a new one with: " + createFromHint)
	}
	key, err := apikeyLoad(e)
	if err != nil {
		return err
	}
	exp, ok := apikeyExp(e)
	fmt.Fprintf(e.Out, "Anyone who sees or photographs this QR code has your API key until %s\n", fmtEpoch(exp, ok))
	fmt.Fprintln(e.Out, "(or until a new key replaces it). Don't show it on a projector or a shared screen.")
	yes, err := e.confirm("Show it now?")
	if err != nil {
		return err
	}
	if !yes {
		fmt.Fprintln(e.Out, "Not shown.")
		return nil
	}
	code, err := qr.Encode(key, qr.L)
	key = ""
	if err != nil {
		return fmt.Errorf("Can't make a QR code of the key: %v", err)
	}
	lines := qrLines(code, qrMargin)
	width, height := code.Size+2*qrMargin, len(lines)
	cols, rows := termSize(e)
	if window || width > cols || height+2 > rows {
		err := errNoWindow
		if window || e.goos() != "windows" { // Windows: no window, only the size message
			err = qrWindow(e, code)
		}
		if err == nil {
			fmt.Fprintln(e.Out, "Closed.")
			return nil
		}
		if window || !errors.Is(err, errNoWindow) {
			return err
		}
		return fmt.Errorf("The terminal is too small for the QR code: it needs %dx%d, it is %dx%d.\n"+
			"Maximise it or make the font smaller (Ctrl+-), then run it again.", width, height+2, cols, rows)
	}
	restore := enableVT(e.Out)
	defer restore()
	fmt.Fprint(e.Out, altScreenOn+strings.Join(lines, "\n")+"\n")
	err = waitEnter("Scan it with mIsardVDI (Scan QR code), then press Enter. ")
	fmt.Fprint(e.Out, altScreenOff)
	if errors.Is(err, errInterrupted) {
		return &ExitError{Code: 130}
	}
	fmt.Fprintln(e.Out, "QR code wiped from the screen.")
	return nil
}
