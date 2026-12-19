//go:build !linux

package browsertoken

import "context"

// SystemPasswords: only Linux Chromium cookies use a keyring password. On Windows Chrome/Edge
// use app-bound encryption, which this program can't undo (Firefox is the supported browser).
func SystemPasswords(context.Context) [][]byte { return nil }
