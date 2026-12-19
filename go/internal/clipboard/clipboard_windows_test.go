package clipboard

import (
	"os"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	getClipboardData           = user32.NewProc("GetClipboardData")
	isClipboardFormatAvailable = user32.NewProc("IsClipboardFormatAvailable")
	globalSize                 = kernel32.NewProc("GlobalSize")
)

// text reads the clipboard's text ("" if none).
func text(t *testing.T) string {
	if err := open(); err != nil {
		t.Fatal(err)
	}
	defer closeClipboard.Call()
	h, _, _ := getClipboardData.Call(cfUnicodeText)
	if h == 0 {
		return ""
	}
	n, _, _ := globalSize.Call(h)
	if n < 2 {
		return ""
	}
	u := make([]uint16, n/2)
	p, _, _ := globalLock.Call(h)
	defer globalUnlock.Call(h)
	moveMemory.Call(uintptr(unsafe.Pointer(&u[0])), p, n/2*2)
	return windows.UTF16ToString(u)
}

func available(t *testing.T, name string) bool {
	n, _ := windows.UTF16PtrFromString(name)
	f, _, _ := registerClipboardFormatW.Call(uintptr(unsafe.Pointer(n)))
	if err := open(); err != nil {
		t.Fatal(err)
	}
	defer closeClipboard.Call()
	r, _, _ := isClipboardFormatAvailable.Call(f)
	return r != 0
}

// TestRealClipboard uses this session's real clipboard (and overwrites it): only when asked,
// ISARDVDI_TEST_CLIPBOARD=1. Afterwards check by hand that Win+V doesn't list "fake-secret".
func TestRealClipboard(t *testing.T) {
	if os.Getenv("ISARDVDI_TEST_CLIPBOARD") != "1" {
		t.Skip("set ISARDVDI_TEST_CLIPBOARD=1 to use the real clipboard")
	}
	seq, err := Set("fake-secret")
	if err != nil {
		t.Fatal(err)
	}
	if got := text(t); got != "fake-secret" {
		t.Fatalf("clipboard text %q", got)
	}
	for _, f := range privacyFormats {
		if !available(t, f) {
			t.Errorf("format %s missing", f)
		}
	}
	// Something else copied since: left alone.
	seq2, err := Set("fake-other")
	if err != nil {
		t.Fatal(err)
	}
	if cleared, err := ClearIf(seq); err != nil || cleared || text(t) != "fake-other" {
		t.Errorf("cleared someone else's copy: %v %v", cleared, err)
	}
	// A clipboard history service reads what was copied: that must not count as a change.
	time.Sleep(3 * time.Second)
	if cleared, err := ClearIf(seq2); err != nil || !cleared || text(t) != "" {
		t.Errorf("not cleared: %v %v", cleared, err)
	}
}
