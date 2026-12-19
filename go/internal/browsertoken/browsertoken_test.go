package browsertoken

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Every test builds its own fake browser profiles in a temporary home: no real profile, no
// keyring (Passwords is a fake or nil).

var now = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

const portal = "https://portal.example.cat"

func tok(payload string) string {
	return "x." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".y"
}

func login(user string, expIn time.Duration) string {
	return tok(fmt.Sprintf(`{"type":"login","session_id":"s1","exp":%d,"data":{"user_id":%q,"name":"N"}}`,
		now.Add(expIn).Unix(), user))
}

func opts(home string) Options {
	return Options{URL: portal, GOOS: "linux", Home: home, ConfigHome: filepath.Join(home, ".config"),
		TempDir: home, Now: func() time.Time { return now }}
}

func mkdb(t *testing.T, path string, stmts ...string) *sql.DB {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	return db
}

func firefox(t *testing.T, home, profile string, cookies ...[3]string) {
	t.Helper()
	db := mkdb(t, filepath.Join(home, ".mozilla", "firefox", profile, "cookies.sqlite"),
		"CREATE TABLE moz_cookies (host TEXT, name TEXT, value TEXT)")
	defer db.Close()
	for _, c := range cookies {
		if _, err := db.Exec("INSERT INTO moz_cookies VALUES (?, ?, ?)", c[0], c[1], c[2]); err != nil {
			t.Fatal(err)
		}
	}
}

func encrypt(key []byte, prefix, host, value string, version int) []byte {
	plain := []byte(value)
	if version >= 24 {
		h := sha256.Sum256([]byte(host))
		plain = append(h[:], plain...)
	}
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	plain = append(plain, []byte(strings.Repeat(string(rune(pad)), pad))...)
	blk, _ := aes.NewCipher(key)
	out := make([]byte, len(plain))
	cipher.NewCBCEncrypter(blk, []byte(strings.Repeat(" ", 16))).CryptBlocks(out, plain)
	return append([]byte(prefix), out...)
}

func chromium(t *testing.T, dir string, version int, rows ...[]any) {
	t.Helper()
	db := mkdb(t, filepath.Join(dir, "Default", "Network", "Cookies"),
		"CREATE TABLE meta (key TEXT, value TEXT)",
		fmt.Sprintf("INSERT INTO meta VALUES ('version', '%d')", version),
		"CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB)")
	defer db.Close()
	for _, r := range rows {
		if _, err := db.Exec("INSERT INTO cookies VALUES (?, ?, ?, ?)", r...); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTwoAccountsNeedAUserID(t *testing.T) {
	home := t.TempDir()
	me, other := login("me", 15*time.Minute), login("other", 30*time.Minute)
	firefox(t, home, "a", [3]string{"portal.example.cat", "isardvdi_session", me})
	firefox(t, home, "b", [3]string{"portal.example.cat", "isardvdi_session", other})
	if _, err := Find(context.Background(), opts(home)); !errors.Is(err, ErrSeveral) {
		t.Fatalf("two accounts, no user id: %v", err)
	}
	o := opts(home)
	o.UserID = "me"
	if got, err := Find(context.Background(), o); err != nil || got != me {
		t.Fatalf("with a user id: %v", err)
	}
}

func TestFirefoxPicksTheLongestAndOnlyThePortal(t *testing.T) {
	home := t.TempDir()
	short, long := login("me", 10*time.Minute), login("me", 50*time.Minute)
	firefox(t, home, "a",
		[3]string{"portal.example.cat", "isardvdi_session", short},
		[3]string{".portal.example.cat", "authorization", long},
		[3]string{"evil.example", "isardvdi_session", login("me", 90*time.Minute)},
		[3]string{"portal.example.cat", "other_cookie", login("me", 90*time.Minute)})
	if got, err := Find(context.Background(), opts(home)); err != nil || got != long {
		t.Fatalf("got %v", err)
	}
}

func TestNoBrowserOrNoUsableToken(t *testing.T) {
	home := t.TempDir()
	if _, err := Find(context.Background(), opts(home)); !errors.Is(err, ErrNone) {
		t.Fatalf("no browser: %v", err)
	}
	apiKey := tok(fmt.Sprintf(`{"type":"external","session_id":"api-key","exp":%d,"data":{"user_id":"me"}}`, now.Add(time.Hour).Unix()))
	firefox(t, home, "a",
		[3]string{"portal.example.cat", "isardvdi_session", login("me", 30*time.Second)}, // less than a minute left
		[3]string{"portal.example.cat", "isardvdi_session", apiKey},
		[3]string{"portal.example.cat", "isardvdi_session", "garbage"})
	if _, err := Find(context.Background(), opts(home)); !errors.Is(err, ErrNone) {
		t.Fatalf("no usable token: %v", err)
	}
}

func TestUsable(t *testing.T) {
	expired, old := login("u", -10*time.Minute), login("u", -48*time.Hour)
	k := tok(fmt.Sprintf(`{"type":"login","session_id":"api-key","exp":%d,"data":{"user_id":"u"}}`, now.Add(time.Hour).Unix()))
	if Usable(expired, "u", false, now) || !Usable(expired, "u", true, now) {
		t.Error("an expired token: refused by default, accepted with allowExpired")
	}
	if Usable(old, "u", true, now) || Usable(k, "u", true, now) {
		t.Error("expired more than a day, or an API key: never")
	}
	if Usable(login("u", time.Hour), "v", false, now) {
		t.Error("another user's token")
	}
	noType := tok(fmt.Sprintf(`{"session_id":"s","exp":%d.5}`, now.Add(time.Hour).Unix()))
	if !Usable(noType, "", false, now) {
		t.Error("no type (older portals), float exp: usable")
	}
	for _, bad := range []string{`{"type":"external","session_id":"s","exp":9999999999}`, `{"session_id":"s","exp":"9999999999"}`, `[1]`} {
		if Usable(tok(bad), "", false, now) {
			t.Errorf("%s: usable", bad)
		}
	}
}

// The newest cookies may be only in the -wal file: the copy must take it along.
func TestFirefoxWAL(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".mozilla", "firefox", "a", "cookies.sqlite")
	db := mkdb(t, path, "PRAGMA journal_mode=WAL", "PRAGMA wal_autocheckpoint=0",
		"CREATE TABLE moz_cookies (host TEXT, name TEXT, value TEXT)")
	defer db.Close() // kept open: the browser is running, nothing checkpointed
	db.SetMaxOpenConns(1)
	me := login("me", time.Hour)
	if _, err := db.Exec("INSERT INTO moz_cookies VALUES ('portal.example.cat','isardvdi_session',?)", me); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path + "-wal"); err != nil || fi.Size() == 0 {
		t.Fatalf("test setup: no WAL (%v)", err)
	}
	if got, err := Find(context.Background(), opts(home)); err != nil || got != me {
		t.Fatalf("WAL cookie not found: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(home, "isardvdi-cookies-*")); len(left) != 0 {
		t.Errorf("private copies left behind: %v", left)
	}
}

func TestChromiumV10AndV11(t *testing.T) {
	home := t.TempDir()
	v10, v11 := login("me", time.Hour), login("me", 2*time.Hour)
	key := chromiumKey([]byte("keyring-password"))
	chromium(t, filepath.Join(home, ".config", "vivaldi"), 24,
		[]any{"portal.example.cat", "isardvdi_session", "", encrypt(V10Key, "v10", "portal.example.cat", v10, 24)})
	o := opts(home)
	calls := 0
	o.Passwords = func(context.Context) [][]byte { calls++; return [][]byte{[]byte("wrong"), []byte("keyring-password")} }
	if got, err := Find(context.Background(), o); err != nil || got != v10 {
		t.Fatalf("v10: %v", err)
	}
	if calls != 0 {
		t.Errorf("the keyring was asked though no cookie needed it")
	}
	chromium(t, filepath.Join(home, ".config", "google-chrome"), 23,
		[]any{".portal.example.cat", "authorization", "", encrypt(key, "v11", ".portal.example.cat", v11, 23)})
	if got, err := Find(context.Background(), o); err != nil || got != v11 {
		t.Fatalf("v11: %v", err)
	}
	if calls != 1 {
		t.Errorf("keyring asked %d times, want once", calls)
	}
	o.Passwords = nil
	if got, err := Find(context.Background(), o); err != nil || got != v10 {
		t.Fatalf("no keyring: the v10 cookie only: %v", err)
	}
}

func TestChromiumDecryptRejectsJunk(t *testing.T) {
	for _, enc := range [][]byte{nil, []byte("v1"), []byte("v12xxxxxxxxxxxxxxxx"), []byte("v10short"), encrypt(V10Key, "v11", "h", "x", 0)} {
		if _, ok := ChromiumDecrypt(enc, "h", 24, nil); ok {
			t.Errorf("%q decrypted", enc)
		}
	}
	if got, ok := ChromiumDecrypt(encrypt(V10Key, "v10", "h", "clear", 24), "h", 24, nil); !ok || got != "clear" {
		t.Errorf("v10 round trip: %q", got)
	}
}

// On Windows only Firefox is read (Chrome/Edge: app-bound encryption), from %APPDATA% and the
// Microsoft Store's folder.
func TestWindowsFirefoxOnly(t *testing.T) {
	home := t.TempDir()
	appdata, local := filepath.Join(home, "AppData", "Roaming"), filepath.Join(home, "AppData", "Local")
	store := login("me", time.Hour)
	db := mkdb(t, filepath.Join(local, "Packages", "Mozilla.Firefox_n80bbvh6b1yt2", "LocalCache", "Roaming",
		"Mozilla", "Firefox", "Profiles", "x.default", "cookies.sqlite"),
		"CREATE TABLE moz_cookies (host TEXT, name TEXT, value TEXT)")
	db.Exec("INSERT INTO moz_cookies VALUES ('portal.example.cat','isardvdi_session',?)", store)
	db.Close()
	chromium(t, filepath.Join(home, ".config", "google-chrome"), 24,
		[]any{"portal.example.cat", "isardvdi_session", login("me", 3*time.Hour), nil})
	o := opts(home)
	o.GOOS, o.AppData, o.LocalAppData = "windows", appdata, local
	if got, err := Find(context.Background(), o); err != nil || got != store {
		t.Fatalf("Store Firefox: %v", err)
	}
	roaming := login("me", 2*time.Hour)
	db = mkdb(t, filepath.Join(appdata, "Mozilla", "Firefox", "Profiles", "y.default", "cookies.sqlite"),
		"CREATE TABLE moz_cookies (host TEXT, name TEXT, value TEXT)")
	db.Exec("INSERT INTO moz_cookies VALUES ('portal.example.cat','isardvdi_session',?)", roaming)
	db.Close()
	if got, err := Find(context.Background(), o); err != nil || got != roaming {
		t.Fatalf("roaming Firefox (lasts longer): %v", err)
	}
}

func TestBrokenDatabaseDoesNotHideTheOthers(t *testing.T) {
	home := t.TempDir()
	bad := filepath.Join(home, ".mozilla", "firefox", "a", "cookies.sqlite")
	os.MkdirAll(filepath.Dir(bad), 0o700)
	os.WriteFile(bad, []byte("not a database"), 0o600)
	me := login("me", time.Hour)
	firefox(t, home, "b", [3]string{"portal.example.cat", "isardvdi_session", me})
	var logs []string
	o := opts(home)
	o.Debug = func(s string) { logs = append(logs, s) }
	if got, err := Find(context.Background(), o); err != nil || got != me {
		t.Fatalf("%v", err)
	}
	if len(logs) == 0 {
		t.Error("the broken database should show in the debug log")
	}
}

func TestCancelled(t *testing.T) {
	home := t.TempDir()
	firefox(t, home, "a", [3]string{"portal.example.cat", "isardvdi_session", login("me", time.Hour)})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Find(ctx, opts(home)); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
}

func TestWSLFindsWindowsFirefox(t *testing.T) {
	home := t.TempDir()
	appdata := filepath.Join(home, "mnt", "c", "Users", "me", "AppData", "Roaming")
	me := login("me", time.Hour)
	db := mkdb(t, filepath.Join(appdata, "Mozilla", "Firefox", "Profiles", "x.default", "cookies.sqlite"),
		"CREATE TABLE moz_cookies (host TEXT, name TEXT, value TEXT)")
	db.Exec("INSERT INTO moz_cookies VALUES ('portal.example.cat','isardvdi_session',?)", me)
	db.Close()
	o := opts(home)
	if _, err := Find(context.Background(), o); err == nil {
		t.Fatal("found without WSLAppData")
	}
	o.WSLAppData = appdata
	if got, err := Find(context.Background(), o); err != nil || got != me {
		t.Fatalf("%v", err)
	}
}
