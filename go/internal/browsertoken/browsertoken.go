// Package browsertoken finds the IsardVDI portal's login token in this computer's web browsers
// (bash: lib/browser_token.py). The portal keeps its login token (a JWT) in a cookie,
// 'isardvdi_session' ('authorization' in older versions). The token belongs to the browser's own
// session, so an API key can be created or renewed with it without a new sign-in, which would
// log the browser out (IsardVDI allows one login session per user).
//
// Supported:
//   - Firefox, on Linux and Windows: its cookies are stored in clear.
//   - Chromium-family browsers on Linux (Chrome, Chromium, Vivaldi, Brave, Edge): cookies are
//     encrypted (v10 with a fixed key, v11 with a key kept in the Secret Service or KWallet).
//   - Not Chrome/Edge on Windows: their cookies use app-bound encryption, which only the browser
//     itself can undo. Firefox, or pasting the cookie, are the ways there.
//
// Every browser database is read from a private copy (the browser may hold it locked, and its
// newest cookies may still be in the -wal file), deleted at once: the copy holds every cookie.
// Only the portal's cookies are queried and decrypted.
package browsertoken

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	_ "modernc.org/sqlite" // pure Go SQLite: the browsers' cookie databases (WAL included)
)

// CookieNames are the portal's session cookies, newest name first.
var CookieNames = [2]string{"isardvdi_session", "authorization"}

var (
	// ErrNone: no browser has a usable token (the portal may not be open: the browser only
	// refreshes the token while a portal tab is open). bash: exit 1.
	ErrNone = errors.New("no open portal session found in this computer's browsers")
	// ErrSeveral: several accounts are logged in and UserID doesn't say which one to take
	// (a shared computer): picking one could create a key for someone else. bash: exit 3.
	ErrSeveral = errors.New("several IsardVDI accounts are logged in in this computer's browsers; not guessing which one is yours")
)

// Options say where to look. Every path comes from here (never from the process environment),
// so tests point them at temporary folders.
type Options struct {
	URL          string // the portal, https://host
	UserID       string // only accept tokens of this IsardVDI user ("": any, but only one account)
	AllowExpired bool   // an expired token too (up to a day), which the portal can still renew
	GOOS         string // "linux" or "windows"
	Home         string // the user's home folder
	ConfigHome   string // Linux: $XDG_CONFIG_HOME ("": Home/.config)
	AppData      string // Windows: %APPDATA%
	LocalAppData string // Windows: %LOCALAPPDATA% (Firefox from the Microsoft Store)
	WSLAppData   string // Linux under WSL: the Windows user's %APPDATA%, as a Linux path (/mnt/c/...)
	TempDir      string // where the private copies go ("": the system's temp folder)
	Now          func() time.Time
	// Passwords returns the candidate passwords of the Chromium cookie key (KWallet, Secret
	// Service). Called at most once, and only if a portal cookie is encrypted with v11.
	// nil: no keyring (only v10 cookies can be read). See SystemPasswords.
	Passwords func(ctx context.Context) [][]byte
	Debug     func(string) // diagnostics (bash: ISARDVDI_DEBUG); may be nil
}

func (o *Options) log(format string, a ...any) {
	if o.Debug != nil {
		o.Debug("browser_token: " + fmt.Sprintf(format, a...))
	}
}

func (o *Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// Claims are the parts of a token's payload this package looks at.
type Claims struct {
	Type      any     // "login", absent or something else
	SessionID any     // "api-key" for an API key
	Exp       float64 // epoch seconds
	HasExp    bool
	UserID    string
}

// ParseClaims decodes a JWT's payload (the signature is not checked: only the server can).
func ParseClaims(tkn string) (Claims, bool) {
	parts := strings.Split(tkn, ".")
	if len(parts) < 2 {
		return Claims{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return Claims{}, false
	}
	var m map[string]any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if dec.Decode(&m) != nil || m == nil {
		return Claims{}, false
	}
	c := Claims{Type: m["type"], SessionID: m["session_id"]}
	if n, ok := m["exp"].(json.Number); ok {
		if f, err := n.Float64(); err == nil {
			c.Exp, c.HasExp = f, true
		}
	}
	if d, ok := m["data"].(map[string]any); ok {
		c.UserID, _ = d["user_id"].(string)
	}
	return c, true
}

// Usable: a portal login token (not an API key), valid for at least another minute (or, with
// allowExpired, expired less than a day ago), of userID if given.
func Usable(tkn, userID string, allowExpired bool, now time.Time) bool {
	c, ok := ParseClaims(tkn)
	if !ok {
		return false
	}
	floor := float64(now.Unix()) + 60
	if allowExpired {
		floor = float64(now.Unix()) - 86400
	}
	isLogin := c.Type == nil || c.Type == "" || c.Type == "login"
	return isLogin && c.SessionID != "api-key" && c.HasExp && c.Exp > floor &&
		(userID == "" || c.UserID == userID)
}

// Find returns the portal's token from this computer's browsers: the one that lasts longest,
// if only one account is logged in (or only UserID's are taken). ErrNone, ErrSeveral, or the
// context's error.
func Find(ctx context.Context, o Options) (string, error) {
	u, err := url.Parse(o.URL)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("not a portal URL: %q", o.URL)
	}
	hosts := [2]string{u.Hostname(), "." + u.Hostname()}
	best := map[string]Claims{}
	tokens := map[string]string{}
	consider := func(tkn string) {
		if !Usable(tkn, o.UserID, o.AllowExpired, o.now()) {
			return
		}
		c, _ := ParseClaims(tkn)
		if b, seen := best[c.UserID]; !seen || c.Exp > b.Exp {
			best[c.UserID], tokens[c.UserID] = c, tkn
		}
	}
	for _, db := range o.firefoxDBs() {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		values, err := firefoxValues(db, hosts, o.TempDir)
		if err != nil {
			o.log("%s: %v", db, err)
			continue
		}
		for _, v := range values {
			consider(v)
		}
	}
	chromium := o.chromiumDBs()
	var keys [][]byte
	keysRead := false
	for _, db := range chromium {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		rows, version, err := chromiumRows(db, hosts, o.TempDir)
		if err != nil {
			o.log("%s: %v", db, err)
			continue
		}
		for _, r := range rows {
			if r.value != "" {
				consider(r.value)
				continue
			}
			if len(r.enc) == 0 {
				continue
			}
			if !keysRead && strings.HasPrefix(string(r.enc), "v11") {
				keysRead = true // only once, and only if a cookie needs it
				if o.Passwords != nil {
					for _, pw := range o.Passwords(ctx) {
						keys = append(keys, chromiumKey(pw))
					}
				}
			}
			if tkn, ok := ChromiumDecrypt(r.enc, r.host, version, keys); ok {
				consider(tkn)
			}
		}
	}
	switch {
	case len(best) == 0:
		return "", ErrNone
	case len(best) > 1:
		o.log("%d different IsardVDI accounts are logged in", len(best))
		return "", ErrSeveral
	}
	for _, t := range tokens {
		return t, nil
	}
	return "", ErrNone
}

// firefoxDBs are the cookie databases of every Firefox profile.
func (o *Options) firefoxDBs() []string {
	var dirs []string
	switch o.GOOS {
	case "windows":
		if o.AppData != "" {
			dirs = append(dirs, filepath.Join(o.AppData, "Mozilla", "Firefox", "Profiles"))
		}
		if o.LocalAppData != "" { // the Microsoft Store's Firefox keeps a virtualised AppData
			pkgs, _ := filepath.Glob(filepath.Join(o.LocalAppData, "Packages", "Mozilla.Firefox_*"))
			for _, p := range pkgs {
				dirs = append(dirs, filepath.Join(p, "LocalCache", "Roaming", "Mozilla", "Firefox", "Profiles"))
			}
		}
	default:
		if o.Home != "" {
			for _, d := range []string{".mozilla/firefox", "snap/firefox/common/.mozilla/firefox",
				".var/app/org.mozilla.firefox/.mozilla/firefox"} {
				dirs = append(dirs, filepath.Join(o.Home, filepath.FromSlash(d)))
			}
		}
		if c := o.configHome(); c != "" {
			dirs = append(dirs, filepath.Join(c, "mozilla", "firefox")) // newer Firefox: XDG folder
		}
		if o.WSLAppData != "" { // under WSL, Windows' Firefox (as bash's windows_firefox_dirs)
			dirs = append(dirs, filepath.Join(o.WSLAppData, "Mozilla", "Firefox", "Profiles"))
		}
	}
	var dbs []string
	for _, d := range dirs {
		m, _ := filepath.Glob(filepath.Join(d, "*", "cookies.sqlite"))
		dbs = append(dbs, m...)
	}
	return dbs
}

func (o *Options) configHome() string {
	if o.ConfigHome != "" {
		return o.ConfigHome
	}
	if o.Home != "" {
		return filepath.Join(o.Home, ".config")
	}
	return ""
}

// ChromiumDirs are the Chromium-family browsers' folders on Linux (Vivaldi uses Chrome's key).
var ChromiumDirs = []string{"google-chrome", "google-chrome-beta", "chromium", "vivaldi",
	"vivaldi-snapshot", "BraveSoftware/Brave-Browser", "microsoft-edge"}

// chromiumDBs are the cookie databases of every Chromium-family profile (Linux only: on Windows
// the cookies use app-bound encryption).
func (o *Options) chromiumDBs() []string {
	if o.GOOS == "windows" {
		o.log("Chrome/Edge on Windows: app-bound encrypted cookies can't be read; only Firefox")
		return nil
	}
	var dirs []string
	if c := o.configHome(); c != "" {
		for _, d := range ChromiumDirs {
			dirs = append(dirs, filepath.Join(c, filepath.FromSlash(d)))
		}
	}
	if o.Home != "" {
		dirs = append(dirs, filepath.Join(o.Home, "snap", "chromium", "common", "chromium"))
	}
	var dbs []string
	for _, d := range dirs {
		profiles, _ := filepath.Glob(filepath.Join(d, "*"))
		for _, p := range profiles {
			for _, name := range []string{filepath.Join("Network", "Cookies"), "Cookies"} {
				if fi, err := os.Stat(filepath.Join(p, name)); err == nil && fi.Mode().IsRegular() {
					dbs = append(dbs, filepath.Join(p, name))
					break
				}
			}
		}
	}
	return dbs
}

// withCopy copies a database (and its -wal/-journal) into a private folder, opens the copy and
// runs f on it. The copy is closed and deleted before returning.
func withCopy(db string, suffixes []string, tempDir string, f func(*sql.DB) error) error {
	tmp, err := os.MkdirTemp(tempDir, "isardvdi-cookies-") // mode 700
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	cp := filepath.Join(tmp, "db")
	if err := copyFile(db, cp); err != nil {
		return err
	}
	for _, s := range suffixes {
		if _, err := os.Stat(db + s); err == nil {
			if err := copyFile(db+s, cp+s); err != nil {
				return err
			}
		}
	}
	con, err := sql.Open("sqlite", cp)
	if err != nil {
		return err
	}
	defer con.Close() // runs before RemoveAll: Windows can't delete an open file
	return f(con)
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func firefoxValues(db string, hosts [2]string, tempDir string) ([]string, error) {
	var out []string
	err := withCopy(db, []string{"-wal"}, tempDir, func(con *sql.DB) error {
		rows, err := con.Query("SELECT value FROM moz_cookies WHERE host IN (?, ?) AND name IN (?, ?)",
			hosts[0], hosts[1], CookieNames[0], CookieNames[1])
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v sql.NullString
			if err := rows.Scan(&v); err != nil {
				return err
			}
			if v.Valid {
				out = append(out, v.String)
			}
		}
		return rows.Err()
	})
	return out, err
}

type chromiumRow struct {
	host  string
	enc   []byte
	value string
}

func chromiumRows(db string, hosts [2]string, tempDir string) ([]chromiumRow, int, error) {
	var out []chromiumRow
	version := 0
	err := withCopy(db, []string{"-journal", "-wal"}, tempDir, func(con *sql.DB) error {
		var v any
		if err := con.QueryRow("SELECT value FROM meta WHERE key='version'").Scan(&v); err == nil {
			switch t := v.(type) {
			case int64:
				version = int(t)
			case string:
				version, _ = strconv.Atoi(t)
			case []byte:
				version, _ = strconv.Atoi(string(t))
			}
		}
		rows, err := con.Query("SELECT host_key, encrypted_value, value FROM cookies "+
			"WHERE host_key IN (?, ?) AND name IN (?, ?)", hosts[0], hosts[1], CookieNames[0], CookieNames[1])
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var host, value sql.NullString
			var enc []byte
			if err := rows.Scan(&host, &enc, &value); err != nil {
				return err
			}
			out = append(out, chromiumRow{host: host.String, enc: enc, value: value.String})
		}
		return rows.Err()
	})
	return out, version, err
}

// chromiumKey is Chromium's AES key from the keyring's password (Linux).
func chromiumKey(password []byte) []byte {
	k, _ := pbkdf2.Key(sha1.New, string(password), []byte("saltysalt"), 1, 16)
	return k
}

// V10Key is the fixed key of 'v10' cookies (no keyring).
var V10Key = chromiumKey([]byte("peanuts"))

// ChromiumDecrypt decrypts a Linux Chromium cookie: 'v10' with the fixed key, 'v11' with one of
// keys. Since database version 24 the clear text starts with SHA-256(host_key).
func ChromiumDecrypt(enc []byte, hostKey string, version int, keys [][]byte) (string, bool) {
	if len(enc) < 3 {
		return "", false
	}
	prefix, body := string(enc[:3]), enc[3:]
	switch prefix {
	case "v10":
		keys = [][]byte{V10Key}
	case "v11":
	default:
		return "", false
	}
	if len(body) == 0 || len(body)%aes.BlockSize != 0 {
		return "", false
	}
	iv := []byte(strings.Repeat(" ", aes.BlockSize))
	for _, key := range keys {
		blk, err := aes.NewCipher(key)
		if err != nil {
			continue
		}
		raw := make([]byte, len(body))
		cipher.NewCBCDecrypter(blk, iv).CryptBlocks(raw, body)
		pad := int(raw[len(raw)-1])
		if pad < 1 || pad > aes.BlockSize {
			continue
		}
		raw = raw[:len(raw)-pad]
		if h := sha256.Sum256([]byte(hostKey)); version >= 24 && len(raw) >= 32 && string(raw[:32]) == string(h[:]) {
			raw = raw[32:]
		}
		if utf8.Valid(raw) {
			return string(raw), true
		}
	}
	return "", false
}
