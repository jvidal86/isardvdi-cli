package commands

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jvidal86/isardvdi-cli/internal/auth"
	"github.com/jvidal86/isardvdi-cli/internal/config"
)

func forgetWorld(t *testing.T, a *akEnv) {
	t.Helper()
	a.setKey(t, akKey(akUID, time.Hour))
	a.Store().Save(auth.TokenName, "t")
	for _, f := range []string{vpnFileName, renewStampName, webSessionName} {
		config.WriteFile(filepath.Join(a.Dir, f), []byte("secret"))
	}
	for _, d := range []string{ProfileDir(a.Dir), filepath.Join(a.Dir, bashProfileDir)} {
		os.MkdirAll(filepath.Join(d, "Default"), 0o700)
		os.WriteFile(filepath.Join(d, "Default", "Cookies"), []byte("x"), 0o600)
	}
}

func TestForget(t *testing.T) {
	a := newAKEnv(t, &keyPortal{})
	forgetWorld(t, a)
	if err := Forget(a.Env, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(a.p.requests(), "DELETE /api/v4/item/user/expire-api-key") {
		t.Error("the API key is revoked on the server first")
	}
	for _, n := range []string{"apikey", "token", vpnFileName, renewStampName, webSessionName, "sso-profile", bashProfileDir} {
		if _, err := os.Stat(filepath.Join(a.Dir, n)); err == nil {
			t.Errorf("%s left", n)
		}
	}
	if _, err := os.Stat(config.File(a.Dir)); err != nil {
		t.Error("the config file must stay")
	}
	if !strings.Contains(a.out.String(), "Removed the cached token, the VPN config and the saved Microsoft sign-in.") ||
		!strings.Contains(a.out.String(), "Kept "+config.File(a.Dir)) {
		t.Errorf("%s", a.out)
	}
	if err := Forget(a.Env, nil); err != nil {
		t.Errorf("nothing left to forget: %v", err)
	}
	if err := Forget(a.Env, []string{"x"}); err == nil {
		t.Error("usage")
	}
}

// wg-quick's tunnel needs the file to come down; NetworkManager's (another interface name) doesn't.
func TestForgetWithTheVPNUp(t *testing.T) {
	a := newAKEnv(t, &keyPortal{})
	forgetWorld(t, a)
	var asked []string
	ifaceUp = func(n string) bool { asked = append(asked, n); return n == "isard-vpn" }
	err := Forget(a.Env, nil)
	if err == nil || !strings.Contains(err.Error(), "isardvdi vpn down") || a.p.requests() != "" || !a.Store().Exists(auth.APIKeyName) {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(filepath.Join(a.Dir, vpnFileName)); err != nil {
		t.Error("the VPN config must stay")
	}
	ifaceUp = func(n string) bool { return n == "isardnew" }
	if err := Forget(a.Env, nil); err != nil {
		t.Fatalf("another interface: %v", err)
	}
	if _, err := os.Stat(filepath.Join(a.Dir, vpnFileName)); err == nil {
		t.Error("VPN config left")
	}
}

// A key whose exp isn't a number: revoked and deleted all the same (bash: no command ran from exp).
func TestForgetBadExpKey(t *testing.T) {
	a := newAKEnv(t, &keyPortal{delCode: 401})
	a.setKey(t, akTok(`{"exp":"HOME[$(touch PWNED)]","type":"external","session_id":"api-key"}`))
	if err := Forget(a.Env, nil); err != nil || a.Store().Exists(auth.APIKeyName) {
		t.Fatalf("%v", err)
	}
}
