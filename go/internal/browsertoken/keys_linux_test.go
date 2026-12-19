package browsertoken

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// fakeSecrets is a Secret Service with Chromium-style items, and fakeKWallet a KWallet.
type fakeSecrets struct {
	items map[dbus.ObjectPath]map[string]string
}

func (f *fakeSecrets) SearchItems(attrs map[string]string) ([]dbus.ObjectPath, []dbus.ObjectPath, *dbus.Error) {
	var found []dbus.ObjectPath
	for p, a := range f.items {
		if a["xdg:schema"] == attrs["xdg:schema"] && a["application"] == attrs["application"] {
			found = append(found, p)
		}
	}
	return found, nil, nil
}

func (f *fakeSecrets) OpenSession(alg string, _ dbus.Variant) (dbus.Variant, dbus.ObjectPath, *dbus.Error) {
	return dbus.MakeVariant(""), "/org/freedesktop/secrets/session/1", nil
}

type fakeItem struct{ secret string }

type secretStruct struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

func (i fakeItem) GetSecret(s dbus.ObjectPath) (secretStruct, *dbus.Error) {
	return secretStruct{Session: s, Parameters: []byte{}, Value: []byte(i.secret), ContentType: "text/plain"}, nil
}

type fakeSession struct{}

func (fakeSession) Close() *dbus.Error { return nil }

type fakeKWallet struct{ pw map[string]string }

func (fakeKWallet) Open(wallet string, wid int64, app string) (int32, *dbus.Error) { return 7, nil }
func (k fakeKWallet) ReadPassword(h int32, folder, key, app string) (string, *dbus.Error) {
	return k.pw[folder+"/"+key], nil
}

// SystemPasswords against a fake Secret Service and KWallet on a PRIVATE session bus. Opt-in
// (it needs dbus-run-session):
//
//	dbus-run-session -- env ISARDVDI_TEST_DBUS=1 go test -run TestSystemPasswordsOnAPrivateBus ./internal/browsertoken
//
// It never touches the real keyring: on the real bus the names are taken, and it stops.
func TestSystemPasswordsOnAPrivateBus(t *testing.T) {
	if os.Getenv("ISARDVDI_TEST_DBUS") != "1" {
		t.Skip("set ISARDVDI_TEST_DBUS=1 inside dbus-run-session")
	}
	if strings.HasPrefix(os.Getenv("DBUS_SESSION_BUS_ADDRESS"), "unix:path=/run/user/") {
		t.Fatal("that is the desktop session's bus, not a private one; stopping")
	}
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, n := range []string{"org.freedesktop.secrets", "org.kde.kwalletd6"} {
		r, err := conn.RequestName(n, dbus.NameFlagDoNotQueue)
		if err != nil || r != dbus.RequestNameReplyPrimaryOwner {
			t.Fatalf("%s is taken: this is not a private bus; stopping (%v)", n, err)
		}
	}
	ss := &fakeSecrets{items: map[dbus.ObjectPath]map[string]string{
		"/org/freedesktop/secrets/collection/login/1": {"xdg:schema": "chrome_libsecret_os_crypt_password_v2", "application": "vivaldi"},
		"/org/freedesktop/secrets/collection/login/2": {"xdg:schema": "chrome_libsecret_os_crypt_password_v1", "application": "chrome"},
	}}
	conn.Export(ss, "/org/freedesktop/secrets", "org.freedesktop.Secret.Service")
	conn.Export(fakeItem{"vivaldi-pw"}, "/org/freedesktop/secrets/collection/login/1", "org.freedesktop.Secret.Item")
	conn.Export(fakeItem{"chrome-pw"}, "/org/freedesktop/secrets/collection/login/2", "org.freedesktop.Secret.Item")
	conn.Export(fakeSession{}, "/org/freedesktop/secrets/session/1", "org.freedesktop.Secret.Session")
	conn.ExportMethodTable(map[string]any{
		"open":         fakeKWallet{}.Open,
		"readPassword": fakeKWallet{pw: map[string]string{"Vivaldi Keys/Vivaldi Safe Storage": "kwallet-pw"}}.ReadPassword,
	}, "/modules/kwalletd6", "org.kde.KWallet")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	got := SystemPasswords(ctx)
	var s []string
	for _, p := range got {
		s = append(s, string(p))
	}
	want := []string{"kwallet-pw", "chrome-pw", "vivaldi-pw"}
	if len(s) != 3 || s[0] != want[0] || s[1] != want[1] || s[2] != want[2] {
		t.Fatalf("got %q, want %q (KWallet first, then the Secret Service by app order)", s, want)
	}
}
