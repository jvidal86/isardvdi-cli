//go:build windows

package dpapi

import (
	"encoding/hex"
	"testing"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The blob decrypts, for this user, to the password in UTF-16LE (what mstsc reads).
func TestProtectPasswordRoundTrip(t *testing.T) {
	h, err := ProtectPassword("pa ss:wörd")
	if err != nil {
		t.Fatal(err)
	}
	b, err := hex.DecodeString(h)
	if err != nil || len(b) == 0 {
		t.Fatalf("not hex: %v", err)
	}
	in := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		t.Fatal(err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	raw := unsafe.Slice(out.Data, out.Size)
	u := make([]uint16, len(raw)/2)
	for i := range u {
		u[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	if got := string(utf16.Decode(u)); got != "pa ss:wörd" {
		t.Errorf("got %q", got)
	}
}
