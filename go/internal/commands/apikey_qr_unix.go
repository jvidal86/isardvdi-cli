//go:build !windows

package commands

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// checkHelper: a helper runs with our credentials, so nobody else may be able to change it or
// its folder (bash: check_helper). Ours and writable by others: fixed; someone else's (but
// root's, not writable by others): refused.
func checkHelper(path string) error {
	for _, p := range []string{path, filepath.Dir(path)} {
		fi, err := os.Stat(p)
		if err != nil {
			return fmt.Errorf("Helper not found: %s (reinstall isardvdi-cli)", path)
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("Refusing to run %s: can't check who owns %s.", path, p)
		}
		writable := fi.Mode().Perm()&0o022 != 0
		switch {
		case int(st.Uid) == os.Getuid():
			if writable {
				if err := os.Chmod(p, fi.Mode().Perm()&^0o022); err != nil {
					return err
				}
			}
		case st.Uid != 0 || writable:
			return fmt.Errorf("Refusing to run %s: %s is writable by, or owned by, another user.", path, p)
		}
	}
	return nil
}

// enableVT: terminals on Unix understand escape sequences already.
func enableVT(io.Writer) func() { return func() {} }
