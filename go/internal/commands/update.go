package commands

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/jvidal86/isardvdi-cli/internal/sanitize"
	"golang.org/x/term"
)

// BuildVersion and BuildCommit are this program's, set by main from its -ldflags: a release's
// tag (v1.2.3) or "dev".
var BuildVersion, BuildCommit = "dev", "unknown"

// The GitHub repository the releases come from (.github/workflows/release.yml publishes them).
const githubRepo = "jvidal86/isardvdi-cli"

// Seams for the tests: GitHub's API, the hosts a download may come from, the HTTP client, the
// running program's path and the system it's built for.
var (
	githubAPI      = "https://api.github.com"
	downloadHosts  = []string{"github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"}
	updateHTTP     = &http.Client{Timeout: 120 * time.Second}
	selfPath       = os.Executable
	updateGOARCH   = runtime.GOARCH
	stderrTerminal = func() bool { return term.IsTerminal(int(os.Stderr.Fd())) }
)

var tagRe = regexp.MustCompile(`^v[0-9]+(\.[0-9]+){0,3}([-+][0-9A-Za-z.-]{1,40})?$`)

type release struct {
	Tag    string `json:"tag_name"`
	Assets []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

// latestRelease asks GitHub for the newest published release.
func latestRelease(timeout time.Duration) (*release, error) {
	c := *updateHTTP
	c.Timeout = timeout
	req, _ := http.NewRequest("GET", githubAPI+"/repos/"+githubRepo+"/releases/latest", nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := c.Do(req)
	if err != nil {
		return nil, errors.New("Couldn't ask GitHub for the latest version (no network?).")
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return nil, errors.New("No release has been published on GitHub yet.")
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GitHub answered HTTP %d to the latest-version question.", resp.StatusCode)
	}
	var r release
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r); err != nil || !tagRe.MatchString(r.Tag) {
		return nil, errors.New("Unexpected answer from GitHub (no valid release tag).")
	}
	return &r, nil
}

// assetName is this system's binary in a release (go.yml's names).
func assetName(goos string) string {
	n := "isardvdi-" + goos + "-" + updateGOARCH
	if goos == "windows" {
		n += ".exe"
	}
	return n
}

// download fetches an https URL from GitHub's hosts only (redirects included), at most max bytes.
func download(raw string, max int64) ([]byte, error) {
	okHost := func(u *url.URL) bool {
		if u.Scheme != "https" {
			return false
		}
		for _, h := range downloadHosts {
			if u.Host == h {
				return true
			}
		}
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || !okHost(u) {
		return nil, fmt.Errorf("Refusing to download from %s: not GitHub.", sanitize.Clean(raw))
	}
	c := *updateHTTP
	c.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) > 5 || !okHost(r.URL) {
			return errors.New("redirected away from GitHub")
		}
		return nil
	}
	resp, err := c.Get(u.String())
	if err != nil {
		return nil, fmt.Errorf("Download failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("Download failed: HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, fmt.Errorf("Download failed: %v", err)
	}
	if int64(len(b)) > max {
		return nil, errors.New("Download failed: the file is too big.")
	}
	return b, nil
}

// checksumFor is name's SHA-256 in a SHA256SUMS file ("<hex>  <name>" lines).
func checksumFor(sums []byte, name string) (string, bool) {
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name && len(f[0]) == 64 {
			if _, err := hex.DecodeString(f[0]); err == nil {
				return strings.ToLower(f[0]), true
			}
		}
	}
	return "", false
}

// Update installs the newest release over this program, after checking its SHA-256.
func Update(e *Env, args []string) error {
	check := false
	switch {
	case len(args) == 0:
	case len(args) == 1 && args[0] == "--check":
		check = true
	default:
		return errors.New("Usage: isardvdi update [--check]")
	}
	r, err := latestRelease(15 * time.Second)
	if err != nil {
		return err
	}
	if r.Tag == BuildVersion {
		fmt.Fprintf(e.Out, "isardvdi is up to date (%s).\n", r.Tag)
		return nil
	}
	if olderTag(r.Tag, BuildVersion) {
		fmt.Fprintf(e.Out, "This isardvdi (%s) is newer than the latest release (%s): nothing to do.\n", BuildVersion, r.Tag)
		return nil
	}
	if BuildVersion == "dev" {
		fmt.Fprintf(e.Out, "The latest isardvdi is %s (this one is a development build).\n", r.Tag)
	} else {
		fmt.Fprintf(e.Out, "A newer isardvdi is available: %s -> %s\n", BuildVersion, r.Tag)
	}
	if check {
		fmt.Fprintln(e.Out, "Update with: isardvdi update")
		return nil
	}
	name := assetName(e.goos())
	var binURL, sumsURL string
	for _, a := range r.Assets {
		switch a.Name {
		case name:
			binURL = a.URL
		case "SHA256SUMS":
			sumsURL = a.URL
		}
	}
	if binURL == "" || sumsURL == "" {
		return fmt.Errorf("Release %s has no %s (or no SHA256SUMS) for this computer.", r.Tag, name)
	}
	sums, err := download(sumsURL, 64<<10)
	if err != nil {
		return err
	}
	want, ok := checksumFor(sums, name)
	if !ok {
		return fmt.Errorf("SHA256SUMS of %s doesn't list %s.", r.Tag, name)
	}
	bin, err := download(binURL, 200<<20)
	if err != nil {
		return err
	}
	if got := sha256.Sum256(bin); hex.EncodeToString(got[:]) != want {
		return errors.New("The download doesn't match its SHA-256 checksum: nothing was installed.")
	}
	self, err := selfPath()
	if err != nil {
		return fmt.Errorf("Can't find this program's file: %v", err)
	}
	if p, err := filepath.EvalSymlinks(self); err == nil {
		self = p
	}
	if err := replaceSelf(self, bin, e.goos()); err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "Updated to %s.\n", r.Tag)
	return nil
}

// replaceSelf puts bin in place of the program at self. The new file is written next to it and
// renamed over it, so a failure leaves the old one. Windows can't overwrite a running .exe, but it
// can rename it: the old one becomes <name>.old, deleted at the next run (cleanOldSelf).
func replaceSelf(self string, bin []byte, goos string) error {
	dir := filepath.Dir(self)
	f, err := os.CreateTemp(dir, ".isardvdi-update-*")
	if err != nil {
		return fmt.Errorf("Can't write to %s (%v): update as the user who installed isardvdi there.", dir, err)
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op once renamed
	if _, err := f.Write(bin); err != nil {
		f.Close()
		return fmt.Errorf("Can't write the new version: %v", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("Can't write the new version: %v", err)
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	if goos == "windows" {
		// A unique name: an older .old may still be running (a long tunnel) and can't be replaced.
		old := fmt.Sprintf("%s.old-%d", self, time.Now().UnixNano())
		removeOldSelves(self)
		if err := os.Rename(self, old); err != nil {
			return fmt.Errorf("Can't move the running program aside: %v", err)
		}
		if err := os.Rename(tmp, self); err != nil {
			os.Rename(old, self) // put the old one back
			return fmt.Errorf("Can't put the new version in place: %v", err)
		}
		return nil
	}
	if err := os.Rename(tmp, self); err != nil {
		return fmt.Errorf("Can't put the new version in place: %v", err)
	}
	return nil
}

// updateNotice: once a day, in a terminal, say when GitHub has a newer release. Never installs.
// A development build says nothing (it isn't from a release). It also removes the .old program
// a Windows update left behind.
func updateNotice(e *Env, name string, args []string) {
	if self, err := selfPath(); err == nil {
		removeOldSelves(self)
	}
	if BuildVersion == "dev" || e.Getenv("ISARDVDI_UPDATE_CHECK") == "0" || !stderrTerminal() {
		return
	}
	stamp := filepath.Join(e.Dir, "update-checked")
	if st, err := os.Stat(stamp); err == nil && e.Now().Sub(st.ModTime()) < 24*time.Hour {
		return
	}
	if err := os.WriteFile(stamp, nil, 0o600); err != nil {
		return
	}
	os.Chtimes(stamp, e.Now(), e.Now())
	if r, err := latestRelease(3 * time.Second); err == nil && r.Tag != BuildVersion && !olderTag(r.Tag, BuildVersion) {
		e.Notef("A newer isardvdi is available (%s): run 'isardvdi update'.", r.Tag)
	}
}

func init() {
	register(Spec{Name: "update", Aliases: []string{"self-update", "upgrade"}, Order: HelpOrder("update"),
		Run: Update, NoHooks: true,
		Help: `update [--check]
    Install the newest release from GitHub over this program (its SHA-256 checked first).
    --check only says whether there is one. In a terminal, isardvdi also says so once a day
    (ISARDVDI_UPDATE_CHECK=0: never).`})
	registerHook(90, updateNotice)
}

// olderTag: release tag a is older than b (both vX.Y.Z, optional -pre). Unparsable: false.
func olderTag(a, b string) bool {
	pa, oka := tagParts(a)
	pb, okb := tagParts(b)
	if !oka || !okb {
		return false
	}
	for i := 0; i < 4; i++ {
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return false
}

// tagParts: v1.2.3 -> [1 2 3 1], v1.2.3-rc1 -> [1 2 3 0] (a pre-release sorts before its release).
func tagParts(t string) ([4]int, bool) {
	var p [4]int
	if !tagRe.MatchString(t) {
		return p, false
	}
	t = strings.TrimPrefix(t, "v")
	t, pre, _ := strings.Cut(t, "-")
	t, _, _ = strings.Cut(t, "+")
	if pre == "" {
		p[3] = 1
	}
	for i, f := range strings.SplitN(t, ".", 3) {
		n, err := strconv.Atoi(f)
		if err != nil {
			return p, false
		}
		p[i] = n
	}
	return p, true
}

// removeOldSelves deletes the programs Windows updates (and install.ps1) moved aside; one still
// running can't be deleted and is left for next time.
func removeOldSelves(self string) {
	m, _ := filepath.Glob(self + ".old*")
	for _, f := range m {
		os.Remove(f)
	}
}
