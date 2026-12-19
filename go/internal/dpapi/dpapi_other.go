//go:build !windows

// Package dpapi encrypts a secret for the current Windows user (DPAPI, CryptProtectData), the
// form mstsc reads a saved password in: "password 51:b:<hex>" in a .rdp file.
package dpapi

import "errors"

// ProtectPassword exists only on Windows.
func ProtectPassword(string) (string, error) {
	return "", errors.New("DPAPI is only on Windows")
}
