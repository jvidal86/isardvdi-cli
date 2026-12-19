package browsertoken

import (
	"context"
	"os"

	"github.com/godbus/dbus/v5"
)

// kwalletEntries: where Chromium-family browsers keep their cookie key in KWallet.
var kwalletEntries = [][2]string{{"Chrome Keys", "Chrome Safe Storage"}, {"Chromium Keys", "Chromium Safe Storage"},
	{"Brave Keys", "Brave Safe Storage"}, {"Vivaldi Keys", "Vivaldi Safe Storage"},
	{"Microsoft Edge Keys", "Microsoft Edge Safe Storage"}}

// libsecretApps: the Secret Service 'application' attribute of each browser's key.
var libsecretApps = []string{"chrome", "chromium", "vivaldi", "brave", "microsoft-edge"}

// SystemPasswords returns the Chromium cookie-key passwords of this desktop session: KWallet's
// first, then the Secret Service's (GNOME Keyring, KWallet's Secret Service). Nothing without a
// session bus. KWallet may ask once whether to let "isardvdi-cli" read the browser's key; a
// locked Secret Service collection asks for its password. ctx bounds both.
func SystemPasswords(ctx context.Context) [][]byte {
	if os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		return nil
	}
	conn, err := dbus.ConnectSessionBus(dbus.WithContext(ctx))
	if err != nil {
		return nil
	}
	defer conn.Close()
	return passwordsOn(ctx, conn)
}

func passwordsOn(ctx context.Context, conn *dbus.Conn) [][]byte {
	var out [][]byte
	seen := map[string]bool{}
	add := func(pw []byte) {
		if len(pw) > 0 && !seen[string(pw)] {
			seen[string(pw)] = true
			out = append(out, pw)
		}
	}
	for _, pw := range kwalletPasswords(ctx, conn) {
		add(pw)
	}
	for _, app := range libsecretApps {
		for _, schema := range []string{"chrome_libsecret_os_crypt_password_v2", "chrome_libsecret_os_crypt_password_v1"} {
			if pw, ok := secretLookup(ctx, conn, map[string]string{"xdg:schema": schema, "application": app}); ok {
				add(pw)
			}
		}
	}
	return out
}

func kwalletPasswords(ctx context.Context, conn *dbus.Conn) [][]byte {
	for _, n := range []string{"6", "5"} {
		obj := conn.Object("org.kde.kwalletd"+n, dbus.ObjectPath("/modules/kwalletd"+n))
		var handle int32
		if err := obj.CallWithContext(ctx, "org.kde.KWallet.open", 0, "kdewallet", int64(0), "isardvdi-cli").Store(&handle); err != nil || handle < 0 {
			continue
		}
		var out [][]byte
		for _, e := range kwalletEntries {
			var pw string
			if obj.CallWithContext(ctx, "org.kde.KWallet.readPassword", 0, handle, e[0], e[1], "isardvdi-cli").Store(&pw) == nil && pw != "" {
				out = append(out, []byte(pw))
			}
		}
		return out
	}
	return nil
}

const (
	ssName  = "org.freedesktop.secrets"
	ssPath  = dbus.ObjectPath("/org/freedesktop/secrets")
	ssIface = "org.freedesktop.Secret.Service"
)

// secretLookup is `secret-tool lookup ATTRS`: the first matching item's secret, unlocking its
// collection if it must (the keyring's own password prompt).
func secretLookup(ctx context.Context, conn *dbus.Conn, attrs map[string]string) ([]byte, bool) {
	svc := conn.Object(ssName, ssPath)
	var unlocked, locked []dbus.ObjectPath
	if svc.CallWithContext(ctx, ssIface+".SearchItems", 0, attrs).Store(&unlocked, &locked) != nil {
		return nil, false
	}
	if len(unlocked) == 0 && len(locked) > 0 {
		if !unlock(ctx, conn, locked[:1]) {
			return nil, false
		}
		unlocked = locked[:1]
	}
	if len(unlocked) == 0 {
		return nil, false
	}
	var ignored dbus.Variant
	var session dbus.ObjectPath
	if svc.CallWithContext(ctx, ssIface+".OpenSession", 0, "plain", dbus.MakeVariant("")).Store(&ignored, &session) != nil {
		return nil, false
	}
	defer conn.Object(ssName, session).CallWithContext(ctx, "org.freedesktop.Secret.Session.Close", 0)
	var secret struct {
		Session     dbus.ObjectPath
		Parameters  []byte
		Value       []byte
		ContentType string
	}
	if conn.Object(ssName, unlocked[0]).CallWithContext(ctx, "org.freedesktop.Secret.Item.GetSecret", 0, session).Store(&secret) != nil {
		return nil, false
	}
	return secret.Value, len(secret.Value) > 0
}

func unlock(ctx context.Context, conn *dbus.Conn, items []dbus.ObjectPath) bool {
	var done []dbus.ObjectPath
	var prompt dbus.ObjectPath
	if conn.Object(ssName, ssPath).CallWithContext(ctx, ssIface+".Unlock", 0, items).Store(&done, &prompt) != nil {
		return false
	}
	if prompt == "/" {
		return len(done) > 0
	}
	opts := []dbus.MatchOption{dbus.WithMatchObjectPath(prompt), dbus.WithMatchInterface("org.freedesktop.Secret.Prompt")}
	if conn.AddMatchSignalContext(ctx, opts...) != nil {
		return false
	}
	defer conn.RemoveMatchSignalContext(context.Background(), opts...)
	ch := make(chan *dbus.Signal, 4)
	conn.Signal(ch)
	defer conn.RemoveSignal(ch)
	if conn.Object(ssName, prompt).CallWithContext(ctx, "org.freedesktop.Secret.Prompt.Prompt", 0, "").Err != nil {
		return false
	}
	for {
		select {
		case <-ctx.Done():
			conn.Object(ssName, prompt).Call("org.freedesktop.Secret.Prompt.Dismiss", 0)
			return false
		case s := <-ch:
			if s.Path != prompt || s.Name != "org.freedesktop.Secret.Prompt.Completed" || len(s.Body) == 0 {
				continue
			}
			dismissed, _ := s.Body[0].(bool)
			return !dismissed
		}
	}
}
