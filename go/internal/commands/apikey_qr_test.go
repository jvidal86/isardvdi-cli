package commands

import (
	"bytes"
	"database/sql"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"rsc.io/qr"
)

func writeFirefoxDB(t *testing.T, path, host, value string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, s := range []string{"CREATE TABLE moz_cookies (host TEXT, name TEXT, value TEXT)",
		"INSERT INTO moz_cookies VALUES ('" + host + "', 'isardvdi_session', '" + value + "')"} {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
}

// A long key (the phone app scans 500+ characters).
func qrKey() string {
	return akTok(`{"type":"external","session_id":"api-key","exp":` + strconv.FormatInt(akNow.Add(200*24*time.Hour).Unix(), 10) +
		`,"data":{"user_id":"` + akUID + `","name":"` + strings.Repeat("x", 300) + `"}}`)
}

func TestQRUsageAndRefusals(t *testing.T) {
	a := newAKEnv(t, &keyPortal{})
	if err := Apikey(a.Env, []string{"qr", "--bogus"}); err == nil || !strings.Contains(err.Error(), "Usage: isardvdi apikey qr") {
		t.Errorf("%v", err)
	}
	if err := Apikey(a.Env, []string{"qr"}); err == nil || !strings.Contains(err.Error(), "No API key") {
		t.Errorf("no key: %v", err)
	}
	a.setKey(t, qrKey())
	qrTerminal = func(*Env) bool { return false }
	if err := Apikey(a.Env, []string{"qr"}); err == nil || !strings.Contains(err.Error(), "run it in a terminal") {
		t.Errorf("no terminal: %v", err)
	}
	qrTerminal = func(*Env) bool { return true }
	a.setKey(t, akKey(akUID, -time.Minute))
	if err := Apikey(a.Env, []string{"qr"}); err == nil || !strings.Contains(err.Error(), "has expired") || len(a.confirm) != 0 {
		t.Errorf("expired: %v", err)
	}
}

func TestQRWarnsFirstNoShowsNothing(t *testing.T) {
	a := newAKEnv(t, &keyPortal{})
	a.setKey(t, qrKey())
	if err := Apikey(a.Env, []string{"qr"}); err != nil {
		t.Fatal(err)
	}
	o := a.out.String()
	if !strings.Contains(o, "Anyone who sees") || !strings.Contains(o, "Not shown.") || strings.Contains(o, altScreenOn) ||
		len(a.confirm) != 1 || a.confirm[0] != "Show it now?" {
		t.Errorf("%q", o)
	}
}

func TestQRDrawnOnTheAlternateScreen(t *testing.T) {
	a := newAKEnv(t, &keyPortal{})
	key := qrKey()
	a.setKey(t, key)
	a.yes = true
	var prompt string
	waitEnter = func(p string) error {
		prompt = p
		if !strings.Contains(a.out.String(), altScreenOn) || strings.Contains(a.out.String(), altScreenOff) {
			t.Error("the code must be on the alternate screen while waiting")
		}
		return nil
	}
	if err := Apikey(a.Env, []string{"qr"}); err != nil {
		t.Fatal(err)
	}
	o := a.out.String()
	if !strings.Contains(o, altScreenOff) || !strings.HasSuffix(o, "QR code wiped from the screen.\n") || !strings.Contains(prompt, "press Enter") {
		t.Errorf("left on Enter: %q", o[len(o)-80:])
	}
	if !strings.ContainsAny(o, "▀▄█") {
		t.Error("no blocks drawn")
	}
	if strings.Contains(o+a.err.String(), key) {
		t.Error("the key itself was printed")
	}
	// What is drawn is the key's QR code, module by module.
	drawn := o[strings.Index(o, altScreenOn)+len(altScreenOn) : strings.Index(o, altScreenOff)]
	code, _ := qr.Encode(key, qr.L)
	if got := decodeBlocks(t, drawn, code.Size+2*qrMargin); !sameModules(got, code, qrMargin) {
		t.Error("the drawn blocks are not the key's QR code")
	}
}

// decodeBlocks turns half-block lines back into light (true) / dark modules.
func decodeBlocks(t *testing.T, drawn string, w int) [][]bool {
	t.Helper()
	var rows [][]bool
	for _, line := range strings.Split(strings.TrimRight(drawn, "\n"), "\n") {
		line = strings.TrimSuffix(strings.TrimPrefix(line, "\x1b[40;37m"), "\x1b[0m")
		top, bottom := make([]bool, 0, w), make([]bool, 0, w)
		for _, r := range line {
			top = append(top, r == '█' || r == '▀')
			bottom = append(bottom, r == '█' || r == '▄')
		}
		if len(top) != w {
			t.Fatalf("line of %d modules, want %d", len(top), w)
		}
		rows = append(rows, top, bottom)
	}
	return rows
}

func sameModules(rows [][]bool, code *qr.Code, m int) bool {
	for y := 0; y < code.Size+2*m; y++ {
		for x := 0; x < code.Size+2*m; x++ {
			in := x >= m && y >= m && x < code.Size+m && y < code.Size+m
			want := !in || !code.Black(x-m, y-m)
			if rows[y][x] != want {
				return false
			}
		}
	}
	return true
}

func TestQRCtrlCLeavesTheAlternateScreen(t *testing.T) {
	a := newAKEnv(t, &keyPortal{})
	a.setKey(t, qrKey())
	a.yes = true
	waitEnter = func(string) error { return errInterrupted }
	err := Apikey(a.Env, []string{"qr"})
	var xe *ExitError
	if !errors.As(err, &xe) || xe.Code != 130 || !strings.HasSuffix(a.out.String(), altScreenOff) {
		t.Errorf("%v %q", err, a.out.String()[a.out.Len()-20:])
	}
}

func TestQRSmallTerminalNoWindowSaysHowBig(t *testing.T) {
	a := newAKEnv(t, &keyPortal{})
	a.setKey(t, qrKey())
	a.yes = true
	termSize = func(*Env) (int, int) { return 80, 24 }
	err := Apikey(a.Env, []string{"qr"}) // no helper installed in the fake home
	if err == nil || !strings.Contains(err.Error(), "terminal is too small") || !strings.Contains(err.Error(), "it is 80x24") ||
		strings.Contains(a.out.String(), altScreenOn) {
		t.Errorf("%v", err)
	}
	if err := Apikey(a.Env, []string{"qr", "--window"}); err == nil || !strings.Contains(err.Error(), "Can't open a window") {
		t.Errorf("--window, no helper: %v", err)
	}
	a.GOOS = "windows"
	if err := Apikey(a.Env, []string{"qr", "--window"}); err == nil || !strings.Contains(err.Error(), "not available on Windows") {
		t.Errorf("--window on Windows: %v", err)
	}
	if err := Apikey(a.Env, []string{"qr"}); err == nil || !strings.Contains(err.Error(), "terminal is too small") {
		t.Errorf("small terminal on Windows: %v", err)
	}
}

// Linux, terminal too small: bash's Qt helper shows it; the PNG goes on its stdin only.
func TestQRWindowThroughTheHelper(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Qt helper and its ownership check are Linux only")
	}
	a := newAKEnv(t, &keyPortal{})
	key := qrKey()
	a.setKey(t, key)
	a.yes = true
	termSize = func(*Env) (int, int) { return 80, 24 }
	data := filepath.Join(t.TempDir(), "share")
	a.vars["XDG_DATA_HOME"] = data
	helper := filepath.Join(data, "isardvdi-cli", "secret_qr.py")
	os.MkdirAll(filepath.Dir(helper), 0o700)
	os.WriteFile(helper, []byte("# fake\n"), 0o666)
	os.Chmod(helper, 0o666) // writable by others: fixed before it runs
	a.LookPath = func(n string) (string, error) { return "/usr/bin/" + n, nil }
	var args []string
	var stdin []byte
	a.Exec = func(c *exec.Cmd) error {
		args = c.Args
		stdin, _ = io.ReadAll(c.Stdin)
		return nil
	}
	if err := Apikey(a.Env, []string{"qr"}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(args, " ") != "/usr/bin/python3 -I "+helper+" --caption Scan with mIsardVDI (Scan QR code), then press any key here" {
		t.Errorf("args %q", args)
	}
	if !bytes.HasPrefix(stdin, []byte("\x89PNG")) || bytes.Contains(stdin, []byte(key)) || strings.Contains(strings.Join(args, " "), key) {
		t.Error("the image (not the key) goes on stdin, nothing on the command line")
	}
	if fi, _ := os.Stat(helper); fi.Mode().Perm()&0o022 != 0 {
		t.Error("a helper writable by others must be fixed first")
	}
	if !strings.HasSuffix(a.out.String(), "Closed.\n") {
		t.Errorf("%q", a.out)
	}
	// The helper fails (no display): the size message.
	a.Exec = func(*exec.Cmd) error { return errors.New("exit 1") }
	if err := Apikey(a.Env, []string{"qr"}); err == nil || !strings.Contains(err.Error(), "too small") {
		t.Errorf("%v", err)
	}
}
