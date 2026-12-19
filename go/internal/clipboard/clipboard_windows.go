// Package clipboard puts a secret on the Windows clipboard the way password managers do: out of
// clipboard history (Win+V) and cloud clipboard sync, and emptied later only if it still holds
// that value. Other systems: the commands package uses bash's Qt helper (Linux) instead.
package clipboard

import (
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	openClipboard              = user32.NewProc("OpenClipboard")
	closeClipboard             = user32.NewProc("CloseClipboard")
	emptyClipboard             = user32.NewProc("EmptyClipboard")
	setClipboardData           = user32.NewProc("SetClipboardData")
	registerClipboardFormatW   = user32.NewProc("RegisterClipboardFormatW")
	getClipboardSequenceNumber = user32.NewProc("GetClipboardSequenceNumber")

	globalAlloc  = kernel32.NewProc("GlobalAlloc")
	globalLock   = kernel32.NewProc("GlobalLock")
	globalUnlock = kernel32.NewProc("GlobalUnlock")
	globalFree   = kernel32.NewProc("GlobalFree")
	moveMemory   = kernel32.NewProc("RtlMoveMemory")
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

// The formats Windows' clipboard history and cloud clipboard look at (documented under
// "Clipboard Formats"): any data in the first one keeps the content out of both; the other two
// hold a DWORD, 0 = no. Same as the bash version's PowerShell code.
var privacyFormats = []string{
	"ExcludeClipboardContentFromMonitorProcessing",
	"CanIncludeInClipboardHistory",
	"CanUploadToCloudClipboard",
}

// open opens the clipboard, waiting up to a second for another program to close it.
func open() error {
	var err error
	for i := 0; i < 20; i++ {
		r, _, e := openClipboard.Call(0)
		if r != 0 {
			return nil
		}
		err = e
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("the clipboard is busy (another program holds it): %v", err)
}

// setData copies b into global memory and hands it to the clipboard (which then owns it).
func setData(format uintptr, b []byte) error {
	h, _, err := globalAlloc.Call(gmemMoveable, uintptr(len(b)))
	if h == 0 {
		return err
	}
	p, _, err := globalLock.Call(h)
	if p == 0 {
		globalFree.Call(h)
		return err
	}
	moveMemory.Call(p, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	globalUnlock.Call(h)
	if r, _, err := setClipboardData.Call(format, h); r == 0 {
		globalFree.Call(h)
		return err
	}
	return nil
}

// Set puts text on the clipboard, kept out of clipboard history and cloud sync, and returns the
// clipboard's sequence number right after: it changes whenever anything else is copied, so
// ClearIf(seq) empties the clipboard only while it still holds this text.
func Set(text string) (uint32, error) {
	u, err := windows.UTF16FromString(text)
	if err != nil {
		return 0, errors.New("the text holds a NUL character")
	}
	b := unsafe.Slice((*byte)(unsafe.Pointer(&u[0])), len(u)*2)
	runtime.LockOSThread() // the clipboard is opened by, and belongs to, one thread
	defer runtime.UnlockOSThread()
	if err := open(); err != nil {
		return 0, err
	}
	if r, _, err := emptyClipboard.Call(); r == 0 {
		closeClipboard.Call()
		return 0, fmt.Errorf("can't empty the clipboard: %v", err)
	}
	// The privacy formats first: a history listening for changes must see them with the text.
	zero := []byte{0, 0, 0, 0}
	for _, name := range privacyFormats {
		n, _ := windows.UTF16PtrFromString(name)
		f, _, err := registerClipboardFormatW.Call(uintptr(unsafe.Pointer(n)))
		if f == 0 {
			emptyClipboard.Call()
			closeClipboard.Call()
			return 0, fmt.Errorf("can't register the clipboard format %s: %v", name, err)
		}
		if err := setData(f, zero); err != nil {
			emptyClipboard.Call()
			closeClipboard.Call()
			return 0, fmt.Errorf("can't mark the clipboard as private: %v", err)
		}
	}
	if err := setData(cfUnicodeText, b); err != nil {
		emptyClipboard.Call()
		closeClipboard.Call()
		return 0, fmt.Errorf("can't put the text on the clipboard: %v", err)
	}
	if r, _, err := closeClipboard.Call(); r == 0 {
		return 0, fmt.Errorf("can't close the clipboard: %v", err)
	}
	seq, _, _ := getClipboardSequenceNumber.Call()
	return uint32(seq), nil
}

// ClearIf empties the clipboard if nothing has changed it since Set returned seq. It says
// whether it did.
func ClearIf(seq uint32) (bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := open(); err != nil {
		return false, err
	}
	defer closeClipboard.Call()
	if now, _, _ := getClipboardSequenceNumber.Call(); uint32(now) != seq {
		return false, nil // something else was copied since: leave it
	}
	if r, _, err := emptyClipboard.Call(); r == 0 {
		return false, fmt.Errorf("can't empty the clipboard: %v", err)
	}
	return true, nil
}

// Detach makes c run on its own: no console window, not stopped by Ctrl-C in this terminal, and
// not waited for.
func Detach(c *exec.Cmd) {
	const detachedProcess = 0x00000008
	c.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: detachedProcess | windows.CREATE_NEW_PROCESS_GROUP,
		HideWindow:    true,
	}
}

// Supported: this system has a clipboard this package can use.
const Supported = true
