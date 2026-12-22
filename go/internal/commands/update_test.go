package commands

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fakeGitHub serves a latest release with this system's binary and SHA256SUMS.
type fakeGitHub struct {
	tag      string
	bin      []byte
	sums     string // "" = the right checksum
	noAsset  bool
	redirect string // the binary redirects there
	goos     string // the system the release's binary is for; "" = linux
	hits     int
}

func (g *fakeGitHub) asset() string {
	if g.goos == "" {
		return assetName("linux")
	}
	return assetName(g.goos)
}

func (g *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	base := "https://" + r.Host
	switch r.URL.Path {
	case "/repos/" + githubRepo + "/releases/latest":
		g.hits++
		if g.tag == "" {
			http.NotFound(w, r)
			return
		}
		assets := `{"name":"SHA256SUMS","browser_download_url":"` + base + `/dl/SHA256SUMS"}`
		if !g.noAsset {
			assets += `,{"name":"` + g.asset() + `","browser_download_url":"` + base + `/dl/bin"}`
		}
		fmt.Fprintf(w, `{"tag_name":"%s","assets":[%s]}`, g.tag, assets)
	case "/dl/SHA256SUMS":
		s := g.sums
		if s == "" {
			h := sha256.Sum256(g.bin)
			s = hex.EncodeToString(h[:]) + "  " + g.asset() + "\n"
		}
		fmt.Fprint(w, s)
	case "/dl/bin":
		if g.redirect != "" {
			http.Redirect(w, r, g.redirect, http.StatusFound)
			return
		}
		w.Write(g.bin)
	default:
		http.NotFound(w, r)
	}
}

// updateEnv points the update seams at a fake GitHub and a fake installed program.
func updateEnv(t *testing.T, g *fakeGitHub, version string) (*Env, *bytes.Buffer, string) {
	t.Helper()
	srv := httptest.NewTLSServer(g)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	self := filepath.Join(t.TempDir(), "isardvdi")
	if err := os.WriteFile(self, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	saved := []any{githubAPI, downloadHosts, updateHTTP, selfPath, updateGOARCH, BuildVersion, stderrTerminal}
	t.Cleanup(func() {
		githubAPI, downloadHosts, updateHTTP = saved[0].(string), saved[1].([]string), saved[2].(*http.Client)
		selfPath, updateGOARCH, BuildVersion = saved[3].(func() (string, error)), saved[4].(string), saved[5].(string)
		stderrTerminal = saved[6].(func() bool)
	})
	githubAPI, downloadHosts, updateHTTP = srv.URL, []string{u.Host}, srv.Client()
	selfPath = func() (string, error) { return self, nil }
	updateGOARCH, BuildVersion = "amd64", version
	var out, errb bytes.Buffer
	now := time.Now()
	return &Env{Out: &out, Err: &errb, Dir: t.TempDir(), GOOS: "linux",
		Getenv: func(string) string { return "" }, Now: func() time.Time { return now }}, &out, self
}

func content(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestUpdateUpToDate(t *testing.T) {
	g := &fakeGitHub{tag: "v1.2.0", bin: []byte("NEW")}
	e, out, self := updateEnv(t, g, "v1.2.0")
	if err := Update(e, nil); err != nil || !strings.Contains(out.String(), "up to date (v1.2.0)") || content(t, self) != "OLD" {
		t.Errorf("%v %q", err, out)
	}
}

func TestUpdateCheckOnlySays(t *testing.T) {
	g := &fakeGitHub{tag: "v1.3.0", bin: []byte("NEW")}
	e, out, self := updateEnv(t, g, "v1.2.0")
	if err := Update(e, []string{"--check"}); err != nil || !strings.Contains(out.String(), "v1.2.0 -> v1.3.0") || content(t, self) != "OLD" {
		t.Errorf("%v %q", err, out)
	}
}

func TestUpdateReplacesTheProgram(t *testing.T) {
	g := &fakeGitHub{tag: "v1.3.0", bin: []byte("NEW")}
	e, out, self := updateEnv(t, g, "v1.2.0")
	if err := Update(e, nil); err != nil {
		t.Fatal(err)
	}
	if content(t, self) != "NEW" || !strings.Contains(out.String(), "Updated to v1.3.0") {
		t.Errorf("%q %q", content(t, self), out)
	}
	if st, _ := os.Stat(self); runtime.GOOS != "windows" && st.Mode().Perm() != 0o755 { // Windows has no mode bits
		t.Errorf("mode %v", st.Mode())
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(self), ".isardvdi-update-*"))
	if len(left) != 0 {
		t.Errorf("temp files left: %v", left)
	}
}

func TestUpdateOnWindowsMovesTheRunningProgramAside(t *testing.T) {
	g := &fakeGitHub{tag: "v1.3.0", bin: []byte("NEW"), goos: "windows"}
	e, _, self := updateEnv(t, g, "v1.2.0")
	e.GOOS = "windows"
	if err := Update(e, nil); err != nil {
		t.Fatal(err)
	}
	olds, _ := filepath.Glob(self + ".old-*")
	if content(t, self) != "NEW" || len(olds) != 1 || content(t, olds[0]) != "OLD" {
		t.Errorf("new %q old %q", content(t, self), olds)
	}
	os.WriteFile(self+".old", []byte("install.ps1's"), 0o600)
	stderrTerminal = func() bool { return false }
	updateNotice(e, "list", nil)
	if m, _ := filepath.Glob(self + ".old*"); len(m) != 0 {
		t.Errorf("the .old programs must be removed at the next run: %v", m)
	}
}

func TestUpdateWantsThisSystemsBinary(t *testing.T) {
	g := &fakeGitHub{tag: "v1.3.0", bin: []byte("NEW")} // a linux binary only
	e, _, self := updateEnv(t, g, "v1.2.0")
	e.GOOS = "windows"
	if err := Update(e, nil); err == nil || !strings.Contains(err.Error(), assetName("windows")) || content(t, self) != "OLD" {
		t.Errorf("%v", err)
	}
}

func TestUpdateRefusesABadChecksum(t *testing.T) {
	g := &fakeGitHub{tag: "v1.3.0", bin: []byte("NEW"), sums: strings.Repeat("0", 64) + "  " + assetName("linux") + "\n"}
	e, _, self := updateEnv(t, g, "v1.2.0")
	if err := Update(e, nil); err == nil || !strings.Contains(err.Error(), "checksum") || content(t, self) != "OLD" {
		t.Errorf("%v, program %q", err, content(t, self))
	}
}

func TestUpdateRefusesOtherHosts(t *testing.T) {
	g := &fakeGitHub{tag: "v1.3.0", bin: []byte("NEW"), redirect: "https://evil.example/x"}
	e, _, self := updateEnv(t, g, "v1.2.0")
	if err := Update(e, nil); err == nil || content(t, self) != "OLD" {
		t.Errorf("a redirect away from GitHub must fail: %v", err)
	}
}

func TestUpdateNoReleaseOrAsset(t *testing.T) {
	e, _, _ := updateEnv(t, &fakeGitHub{}, "v1.2.0")
	if err := Update(e, nil); err == nil || !strings.Contains(err.Error(), "No release") {
		t.Errorf("%v", err)
	}
	e, _, _ = updateEnv(t, &fakeGitHub{tag: "v1.3.0", noAsset: true}, "v1.2.0")
	if err := Update(e, nil); err == nil || !strings.Contains(err.Error(), "no isardvdi-linux-amd64") {
		t.Errorf("%v", err)
	}
	e, _, _ = updateEnv(t, &fakeGitHub{tag: "v1.3.0"}, "v1.2.0")
	if err := Update(e, []string{"--now"}); err == nil || !strings.HasPrefix(err.Error(), "Usage") {
		t.Errorf("%v", err)
	}
}

func TestUpdateRefusesABadTag(t *testing.T) {
	e, _, _ := updateEnv(t, &fakeGitHub{tag: "v1; rm -rf /"}, "v1.2.0")
	if err := Update(e, nil); err == nil || !strings.Contains(err.Error(), "no valid release tag") {
		t.Errorf("%v", err)
	}
}

func TestUpdateNoticeOncePerDay(t *testing.T) {
	g := &fakeGitHub{tag: "v1.3.0"}
	e, _, _ := updateEnv(t, g, "v1.2.0")
	var errb bytes.Buffer
	e.Err = &errb
	stderrTerminal = func() bool { return true }
	updateNotice(e, "list", nil)
	updateNotice(e, "list", nil)
	if g.hits != 1 || strings.Count(errb.String(), "run 'isardvdi update'") != 1 {
		t.Errorf("hits %d, %q", g.hits, errb.String())
	}
	// Not in a development build, not with ISARDVDI_UPDATE_CHECK=0, not without a terminal.
	for _, tc := range []struct {
		version, check string
		term           bool
	}{{"dev", "", true}, {"v1.2.0", "0", true}, {"v1.2.0", "", false}} {
		g := &fakeGitHub{tag: "v1.3.0"}
		e, _, _ := updateEnv(t, g, tc.version)
		e.Getenv = func(k string) string { return map[string]string{"ISARDVDI_UPDATE_CHECK": tc.check}[k] }
		stderrTerminal = func() bool { return tc.term }
		updateNotice(e, "list", nil)
		if g.hits != 0 {
			t.Errorf("%+v: asked GitHub", tc)
		}
	}
}

func TestUpdateNoticeNeverOffersAnOlderRelease(t *testing.T) {
	g := &fakeGitHub{tag: "v0.1.1"}
	e, _, _ := updateEnv(t, g, "v0.2.0-rc1")
	var errb bytes.Buffer
	e.Err = &errb
	stderrTerminal = func() bool { return true }
	updateNotice(e, "list", nil)
	if g.hits != 1 || errb.Len() != 0 {
		t.Errorf("hits %d, %q", g.hits, errb.String())
	}
}

func TestUpdateNeverInstallsAnOlderRelease(t *testing.T) {
	g := &fakeGitHub{tag: "v1.2.0", bin: []byte("OLDER")}
	e, out, self := updateEnv(t, g, "v1.3.0")
	if err := Update(e, nil); err != nil || !strings.Contains(out.String(), "newer than the latest release") || content(t, self) != "OLD" {
		t.Errorf("%v %q", err, out)
	}
	for _, c := range []struct {
		a, b  string
		older bool
	}{{"v1.2.0", "v1.3.0", true}, {"v1.10.0", "v1.9.0", false}, {"v1.3.0-rc1", "v1.3.0", true},
		{"v1.3.0", "v1.3.0-rc1", false}, {"v2", "v1.9.9", false}, {"dev", "v1.0.0", false}} {
		if olderTag(c.a, c.b) != c.older {
			t.Errorf("olderTag(%s, %s) = %v", c.a, c.b, !c.older)
		}
	}
}
