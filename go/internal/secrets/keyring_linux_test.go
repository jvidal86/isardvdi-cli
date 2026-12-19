//go:build linux

package secrets

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The bash version's items and ours are the same items: what one stores, the other reads and
// removes. Uses the running keyring with a throwaway item "selftest-go" (as the bash tests'
// "selftest"); opt-in: ISARDVDI_TEST_KEYRING=1, with secret-tool installed.
func TestSameItemsAsSecretTool(t *testing.T) {
	if os.Getenv("ISARDVDI_TEST_KEYRING") != "1" || !systemKeyringRunning() {
		t.Skip("set ISARDVDI_TEST_KEYRING=1 in a desktop session with a running keyring")
	}
	if _, err := exec.LookPath("secret-tool"); err != nil {
		t.Skip("secret-tool not installed")
	}
	const name = "selftest-go"
	k := systemKeyring{}
	lookup := func() string {
		out, _ := exec.Command("secret-tool", "lookup", "service", Service, "item", name).Output()
		return string(out)
	}
	t.Cleanup(func() { exec.Command("secret-tool", "clear", "service", Service, "item", name).Run() })

	if err := k.Set(Service, name, "from-go"); err != nil {
		t.Fatal(err)
	}
	if got := lookup(); got != "from-go" {
		t.Errorf("secret-tool read %q", got)
	}
	if err := k.Set(Service, name, "from-go-2"); err != nil { // replaces, never duplicates
		t.Fatal(err)
	}
	if got := lookup(); got != "from-go-2" {
		t.Errorf("after a second Set secret-tool read %q", got)
	}
	cmd := exec.Command("secret-tool", "store", "--label=isardvdi-cli "+name, "service", Service, "item", name)
	cmd.Stdin = strings.NewReader("from-bash")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if got, err := k.Get(Service, name); err != nil || got != "from-bash" {
		t.Errorf("Go read %q, %v", got, err)
	}
	if err := k.Delete(Service, name); err != nil {
		t.Fatal(err)
	}
	if got := lookup(); got != "" {
		t.Errorf("still there after Delete: %q", got)
	}
	if _, err := k.Get(Service, name); err != ErrNotFound {
		t.Errorf("Get after Delete: %v", err)
	}
}
