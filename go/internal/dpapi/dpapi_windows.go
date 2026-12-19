//go:build windows

// Package dpapi encrypts a secret for the current Windows user (DPAPI, CryptProtectData), the
// form mstsc reads a saved password in: "password 51:b:<hex>" in a .rdp file.
package dpapi

import (
	"encoding/hex"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ProtectPassword returns the hex DPAPI blob of pw (UTF-16LE, as mstsc expects). Only this user,
// on this computer, can decrypt it.
func ProtectPassword(pw string) (string, error) {
	u := utf16.Encode([]rune(pw))
	if len(u) == 0 {
		return "", nil
	}
	in := windows.DataBlob{Size: uint32(len(u) * 2), Data: (*byte)(unsafe.Pointer(&u[0]))}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return "", err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	b := unsafe.Slice(out.Data, out.Size)
	// Wipe the plain copy; the Go string itself can't be wiped.
	for i := range u {
		u[i] = 0
	}
	return hex.EncodeToString(b), nil
}
