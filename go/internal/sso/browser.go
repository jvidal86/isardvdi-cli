package sso

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
)

// FindBrowser returns a Chromium-family browser to drive: $ISARDVDI_BROWSER if set, else the
// first one installed. Windows: Edge (every Windows 10/11 has it), then Chrome. Elsewhere:
// Chrome, Chromium, Edge, then the Chromium that the bash version's installer put in
// Playwright's cache.
func FindBrowser() (string, error) {
	if p := os.Getenv("ISARDVDI_BROWSER"); p != "" {
		if isFile(p) {
			return p, nil
		}
		if lp, err := exec.LookPath(p); err == nil {
			return lp, nil
		}
		return "", errors.New("ISARDVDI_BROWSER names no browser: " + p)
	}
	for _, p := range candidates() {
		if filepath.IsAbs(p) {
			if isFile(p) {
				return p, nil
			}
		} else if lp, err := exec.LookPath(p); err == nil {
			return lp, nil
		}
	}
	return "", errors.New("No browser found for the Microsoft sign-in. Install Microsoft Edge, Google Chrome or\n" +
		"Chromium, or set ISARDVDI_BROWSER to the browser's program file.")
}

func candidates() []string {
	switch runtime.GOOS {
	case "windows":
		var c []string
		for _, app := range []string{`Microsoft\Edge\Application\msedge.exe`, `Google\Chrome\Application\chrome.exe`} {
			for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles", "LocalAppData"} {
				if d := os.Getenv(env); d != "" {
					c = append(c, filepath.Join(d, app))
				}
			}
		}
		return c
	case "darwin":
		return []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
		}
	}
	c := []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
		"microsoft-edge", "microsoft-edge-stable"}
	return append(c, playwrightChromium()...)
}

// playwrightChromium: Playwright's Chromium builds, newest first.
func playwrightChromium() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	m, _ := filepath.Glob(filepath.Join(home, ".cache", "ms-playwright", "chromium-*", "chrome-linux*", "chrome"))
	sort.Sort(sort.Reverse(sort.StringSlice(m)))
	return m
}

func isFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}
