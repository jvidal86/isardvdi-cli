package commands

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jvidal86/isardvdi-cli/internal/tty"
)

const (
	clsActive = `{"bastion_enabled":true,"ssh":{"enabled":true,"port":22},"id":"` + clsTG + `","bastion_domain":"bastion.example.cat","bastion_ssh_port":"443"}`
	// A real public key (ssh-keygen, throwaway) and what ssh-keygen -lf says of it.
	clsPub   = `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICMSyF3m2wqFvAIVfoD+mhwyuzJPhexHbsjpgsefsKn3 test-ed25519`
	clsPubFP = `256 SHA256:kjLh8XbEEbESprrYRljghyvU9ATVhNGuVTB2Ib7cr6k test-ed25519 (ED25519)`
)

func bastionAPI() *classAPI {
	f := newClassAPI()
	f.routes["GET /api/v4/item/desktop/"+clsS1+"/bastion/active"] = clsActive
	f.routes["GET /api/v4/item/desktop/"+clsMine+"/bastion/active"] = clsActive
	f.routes["GET /api/v4/item/deployment/"+clsD1+"/bastion"] = `{"ssh":{"enabled":false,"port":2222},"http":{"enabled":true,"http_port":80,"https_port":443}}`
	f.routes["GET /api/v4/item/desktop/"+clsMine+"/bastion"] = `{"ssh":{"enabled":false,"port":22,"authorized_keys":["ssh-ed25519 KEEP me"]},"http":{"enabled":false},"domains":["d.example"]}`
	f.routes["GET /api/v4/item/user/bastion-ssh-key"] = `{"ssh_key":"` + clsPub + `"}`
	return f
}

// == 5 the server's values are checked before they could reach ssh
func TestBastionActiveChecksServerValues(t *testing.T) {
	f := bastionAPI()
	e, _, _ := classEnv(t, f, nil)
	b, err := e.bastionActive(clsS1)
	if err != nil || b.Target != clsTG || b.Host != "bastion.example.cat" || b.Port != 443 {
		t.Fatalf("%+v %v", b, err)
	}
	for _, bad := range []string{`"bastion_domain":"evil.example -oProxyCommand=x"`, `"bastion_ssh_port":"99999"`,
		`"id":"../x"`, `"bastion_domain":"-oProxyCommand=x"`, `"bastion_ssh_port":"-1"`, `"bastion_domain":null`} {
		key := bad[:strings.Index(bad, ":")]
		f.set("GET /api/v4/item/desktop/"+clsS1+"/bastion/active", replaceField(clsActive, key, bad))
		if _, err := e.bastionActive(clsS1); err == nil || !strings.Contains(err.Error(), "invalid bastion") {
			t.Errorf("server value %s accepted: %v", bad, err)
		}
	}
	f.set("GET /api/v4/item/desktop/"+clsS1+"/bastion/active", replaceField(clsActive, `"bastion_ssh_port"`, `"bastion_ssh_port":"0443"`))
	if b, err := e.bastionActive(clsS1); err != nil || b.Port != 443 {
		t.Errorf("a port with a leading zero is read as decimal 443: %+v %v", b, err)
	}
	f.set("GET /api/v4/item/desktop/"+clsS1+"/bastion/active", replaceField(clsActive, `"bastion_ssh_port"`, `"bastion_ssh_port":2222`))
	if b, err := e.bastionActive(clsS1); err != nil || b.Port != 2222 {
		t.Errorf("a numeric port: %+v %v", b, err)
	}
	f.set("GET /api/v4/item/desktop/"+clsS1+"/bastion/active", `{"exists":false,"ssh":{"enabled":false,"port":22},"bastion_enabled":false}`)
	if _, err := e.bastionActive(clsS1); !errors.Is(err, errBastionSSHOff) {
		t.Errorf("no bastion target yet: off, got %v", err)
	}
	f.set("GET /api/v4/item/desktop/"+clsS1+"/bastion/active", `{"ssh":{"enabled":true},"bastion_enabled":false}`)
	if _, err := e.bastionActive(clsS1); err == nil || !strings.Contains(err.Error(), "switched off on this portal") {
		t.Errorf("bastion off on the portal: %v", err)
	}
}

// replaceField puts field (`"key":value`) in place of key's field in the JSON object js.
func replaceField(js, key, field string) string {
	i := strings.Index(js, key+":")
	j := i + len(key) + 1
	depth := 0
	for ; j < len(js); j++ {
		c := js[j]
		if c == '{' || c == '[' {
			depth++
		} else if c == '}' || c == ']' {
			if depth == 0 {
				break
			}
			depth--
		} else if c == ',' && depth == 0 {
			break
		}
	}
	return js[:i] + field + js[j:]
}

// == 5b the bastion host is remembered
func TestBastionHostConfirmed(t *testing.T) {
	e, _, errb := classEnv(t, newClassAPI(), nil)
	if err := e.bastionHostConfirmed("bastion.example.cat:443"); err != nil {
		t.Fatal(err)
	}
	f := e.bastionHostFile()
	if b, _ := os.ReadFile(f); string(b) != "bastion.example.cat:443\n" || !strings.Contains(errb.String(), "first use") {
		t.Errorf("first use remembered: %q %q", b, errb)
	}
	if st, _ := os.Stat(f); st.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' { // Windows: ACLs
		t.Errorf("mode %v", st.Mode())
	}
	if err := e.bastionHostConfirmed("bastion.example.cat:443"); err != nil {
		t.Errorf("same host: %v", err)
	}
	e.Confirm = func(string) (bool, error) { return false, tty.ErrNoTerminal }
	err := e.bastionHostConfirmed("evil.example.org:443")
	if b, _ := os.ReadFile(f); err == nil || !strings.Contains(err.Error(), "No terminal") || string(b) != "bastion.example.cat:443\n" ||
		!strings.Contains(errb.String(), "different bastion") {
		t.Errorf("a different host, no terminal: refused, file unchanged: %v %q", err, b)
	}
	e.Confirm = func(string) (bool, error) { return false, nil }
	if err := e.bastionHostConfirmed("evil.example.org:443"); err == nil || !strings.Contains(err.Error(), "Not connected") {
		t.Errorf("answered no: %v", err)
	}
	e.Confirm = func(string) (bool, error) { return true, nil }
	if err := e.bastionHostConfirmed("new.example.org:443"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(f); string(b) != "new.example.org:443\n" {
		t.Errorf("answered yes: remembered, got %q", b)
	}
}

func TestBastionStatus(t *testing.T) {
	f := bastionAPI()
	e, out, _ := classEnv(t, f, nil)
	if err := Bastion(e, []string{"status", "ASIX.1", "abdellah"}); err != nil {
		t.Fatal(err)
	}
	want := "SSH through the bastion: on.\nConnect with: isardvdi ssh ASIX.1 abdellah\n         (or: ssh " + clsTG + "@bastion.example.cat -p 443)\n"
	if out.String() != want {
		t.Errorf("got %q\nwant %q", out, want)
	}
	out.Reset()
	f.set("GET /api/v4/item/desktop/"+clsS1+"/bastion/active", `{"bastion_enabled":true,"ssh":{"enabled":false}}`)
	if err := Bastion(e, []string{"status", "Ubuntu 24", "abdellah"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "off. Switch it on with: isardvdi bastion on "+clsD1+"   (for the whole deployment)") {
		t.Errorf("off: says how to switch it on: %q", out)
	}
	out.Reset()
	if err := Bastion(e, []string{"status", "--desktop", "coolify"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Connect with: isardvdi ssh coolify\n") {
		t.Errorf("--desktop: %q", out)
	}
	out.Reset()
	if err := Bastion(e, []string{"status", "asix.1"}); err != nil {
		t.Fatal(err)
	}
	if out.String() != "SSH through the bastion: off (desktop port 2222)\nHTTP through the bastion: on\n" {
		t.Errorf("deployment: %q", out)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"status", "asix.1", "--port", "22"}, "--port only applies to on"},
		{[]string{"status", "asix.1", "--desktop", "coolify"}, "not both"},
		{[]string{"status"}, "Usage: isardvdi bastion status"},
		{[]string{"status", "a", "b", "c"}, "Usage: isardvdi bastion status"},
		{[]string{"nope"}, "isardvdi bastion key [PUBLIC-KEY-FILE]"},
		{[]string{"status", "--desktop"}, "--desktop needs a desktop"},
	} {
		if err := Bastion(e, c.args); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v", c.args, err)
		}
	}
	if f.writes() != "" {
		t.Errorf("status changed something: %q", f.writes())
	}
}

func TestShellWord(t *testing.T) {
	for in, want := range map[string]string{"ASIX.1": "ASIX.1", "Ubuntu 24": "'Ubuntu 24'", "it's": `'it'\''s'`, "": "''", "a\x1bb": "'a?b'"} {
		if got := shellWord(in, "linux"); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if got := shellWord("Ubuntu 24", "windows"); got != `"Ubuntu 24"` {
		t.Errorf("windows: %q", got)
	}
}

// == 6 bastion on/off/key
func TestBastionOnOff(t *testing.T) {
	f := bastionAPI()
	e, out, _ := classEnv(t, f, nil)
	if err := Bastion(e, []string{"on", "ASIX.1"}); err != nil {
		t.Fatal(err)
	}
	if w := f.writes(); w != `PUT /api/v4/item/deployment/`+clsD1+`/bastion {"ssh":{"enabled":true,"port":2222},"http":{"enabled":true,"http_port":80,"https_port":443}}` {
		t.Errorf("deployment on: keeps its port and HTTP settings: %q", w)
	}
	if out.String() != "SSH through the bastion is now on for every desktop of \"Ubuntu 24 server ASIX.1\".\nConnect with: isardvdi ssh <deployment> <student>\n" {
		t.Errorf("out %q", out)
	}

	f = bastionAPI()
	e, _, _ = classEnv(t, f, nil)
	if err := Bastion(e, []string{"off", "ASIX.1", "--port", "22"}); err != nil {
		t.Fatal(err)
	}
	if w := f.writes(); !strings.HasPrefix(w, `PUT /api/v4/item/deployment/`+clsD1+`/bastion {"ssh":{"enabled":false,"port":22}`) {
		t.Errorf("deployment off --port 22: %q", w)
	}

	// The names are only for the message: a list that fails after the PUT changes nothing.
	f = bastionAPI()
	f.set("GET /api/v4/item/deployment/"+clsD2+"/bastion", `{"ssh":{"enabled":true,"port":22}}`)
	f.set("GET /api/v4/items/deployments", `HTTP 503 down`)
	e, out, _ = classEnv(t, f, nil)
	if err := Bastion(e, []string{"off", clsD1, clsD2}); err != nil || f.count("PUT ") != 2 ||
		!strings.Contains(out.String(), "now off for every desktop of \"\".") {
		t.Errorf("deployment list failing after the PUT: %v, %d PUTs, %q", err, f.count("PUT "), out)
	}

	f = bastionAPI()
	f.set("GET /api/v4/item/deployment/"+clsD1+"/bastion", `{}`)
	e, _, _ = classEnv(t, f, nil)
	if err := Bastion(e, []string{"on", clsD1}); err != nil {
		t.Fatal(err)
	}
	if w := f.writes(); w != `PUT /api/v4/item/deployment/`+clsD1+`/bastion {"ssh":{"enabled":true,"port":22},"http":{"enabled":false}}` {
		t.Errorf("deployment with no settings yet: %q", w)
	}

	f = bastionAPI()
	e, out, _ = classEnv(t, f, nil)
	if err := Bastion(e, []string{"on", "--desktop", "coolify"}); err != nil {
		t.Fatal(err)
	}
	want := `PUT /api/v4/item/desktop/` + clsMine + `/bastion {"ssh":{"enabled":true,"port":22,"authorized_keys":["ssh-ed25519 KEEP me"]},"http":{"enabled":false},"domains":["d.example"]}`
	if w := f.writes(); w != want {
		t.Errorf("own desktop on: keeps its keys and domains:\n%s\nwant\n%s", w, want)
	}
	if !strings.Contains(out.String(), "Connect with: isardvdi ssh coolify --bastion") {
		t.Errorf("out %q", out)
	}

	f = bastionAPI()
	e, _, _ = classEnv(t, f, nil)
	if err := Bastion(e, []string{"off", "--desktop", "coolify", "--port", "2022"}); err != nil {
		t.Fatal(err)
	}
	if w := f.writes(); !strings.Contains(w, `{"ssh":{"enabled":false,"port":2022,"authorized_keys"`) {
		t.Errorf("own desktop --port: %q", w)
	}

	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"on", "--desktop", clsS1}, "isn't yours"},
		{[]string{"on", "ASIX.1", "--port", "70000"}, "--port needs a port number"},
		{[]string{"on", "ASIX.1", "--port"}, "--port needs a port number"},
		{[]string{"on"}, "Usage: isardvdi bastion on|off"},
		{[]string{"on", "x", "--desktop", "coolify"}, "not both"},
		{[]string{"on", "--frob"}, "Unknown flag"},
	} {
		f := bastionAPI()
		e, _, _ := classEnv(t, f, nil)
		if err := Bastion(e, c.args); err == nil || !strings.Contains(err.Error(), c.want) || f.writes() != "" {
			t.Errorf("%v: %v, writes %q", c.args, err, f.writes())
		}
	}

	// An answer we can't read is never written back (it would replace the keys and domains).
	for _, bad := range []string{`[]`, `{"ssh":"x"}`, `not json`} {
		f := bastionAPI()
		f.set("GET /api/v4/item/desktop/"+clsMine+"/bastion", bad)
		f.set("GET /api/v4/item/deployment/"+clsD1+"/bastion", bad)
		e, _, _ := classEnv(t, f, nil)
		if err := Bastion(e, []string{"on", "--desktop", "coolify"}); err == nil || f.writes() != "" {
			t.Errorf("desktop, GET %q: %v, writes %q", bad, err, f.writes())
		}
		if err := Bastion(e, []string{"on", "ASIX.1"}); err == nil || f.writes() != "" {
			t.Errorf("deployment, GET %q: %v, writes %q", bad, err, f.writes())
		}
	}
}

func TestBastionKey(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, c := range []struct {
		name, content, want string
	}{
		{"k", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk=\n-----END OPENSSH PRIVATE KEY-----\n", "is a PRIVATE key"},
		{"mixed.pub", clsPub + "\n-----BEGIN OPENSSH PRIVATE KEY-----\n", "is a PRIVATE key"},
		{"two.pub", "ssh-ed25519 AAAA a\nssh-ed25519 BBBB b\n", "exactly one public key"},
		{"empty.pub", "# nothing\n\n", "exactly one public key"},
		{"fake.pub", "ssh-ed25519 AAAA x\n", "doesn't look like an SSH public key"},
		{"opt.pub", "-oProxyCommand=x AAAA\n", "doesn't look like an SSH public key"},
	} {
		f := bastionAPI()
		e, _, _ := classEnv(t, f, nil)
		if err := Bastion(e, []string{"key", write(c.name, c.content)}); err == nil || !strings.Contains(err.Error(), c.want) || f.writes() != "" {
			t.Errorf("%s: %v, writes %q", c.name, err, f.writes())
		}
	}
	f := bastionAPI()
	e, out, _ := classEnv(t, f, nil)
	if err := Bastion(e, []string{"key", filepath.Join(dir, "missing.pub")}); err == nil || !strings.Contains(err.Error(), "No such file") {
		t.Errorf("missing: %v", err)
	}
	if err := Bastion(e, []string{"key", dir}); err == nil || !strings.Contains(err.Error(), "No such file") {
		t.Errorf("a folder: %v", err)
	}
	if err := Bastion(e, []string{"key", "a", "b"}); err == nil || !strings.Contains(err.Error(), "Usage: isardvdi bastion key") {
		t.Errorf("two args: %v", err)
	}
	// A Windows .pub (CRLF), with a comment line: the key alone is sent.
	p := write("id_ed25519.pub", "# mine\r\n"+clsPub+"\r\n")
	if err := Bastion(e, []string{"key", p}); err != nil {
		t.Fatal(err)
	}
	if w := f.writes(); w != `PUT /api/v4/item/user/bastion-ssh-key {"ssh_key":"`+clsPub+`"}` {
		t.Errorf("public key sent as ssh_key: %q", w)
	}
	if !strings.Contains(out.String(), "Your portal profile's SSH key is now: "+clsPubFP+"\n") {
		t.Errorf("out %q", out)
	}

	// ~ is the home folder from the environment (PowerShell doesn't expand it).
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	os.WriteFile(filepath.Join(home, ".ssh", "id_ed25519.pub"), []byte(clsPub+"\n"), 0o600)
	f = bastionAPI()
	e, _, _ = classEnv(t, f, map[string]string{"HOME": home})
	if err := Bastion(e, []string{"key", "~/.ssh/id_ed25519.pub"}); err != nil || f.count("PUT") != 1 {
		t.Errorf("~ expanded: %v", err)
	}

	// Show: the fingerprint, or how to add one.
	e, out, _ = classEnv(t, bastionAPI(), nil)
	if err := Bastion(e, []string{"key"}); err != nil || out.String() != clsPubFP+"\n" {
		t.Errorf("show: %v %q", err, out)
	}
	f = bastionAPI()
	f.set("GET /api/v4/item/user/bastion-ssh-key", `{"ssh_key":""}`)
	e, out, _ = classEnv(t, f, map[string]string{"USERPROFILE": `C:\Users\teacher`})
	if err := Bastion(e, []string{"key"}); err != nil || out.String() != "No SSH key in your portal profile. Add one: isardvdi bastion key ~/.ssh/id_ed25519.pub\n" {
		t.Errorf("none: %v %q", err, out)
	}
	out.Reset()
	e.GOOS = "windows"
	if err := Bastion(e, []string{"key"}); err != nil || !strings.Contains(out.String(), `C:\Users\teacher`) {
		t.Errorf("none, Windows: the real path: %v %q", err, out)
	}
	f.set("GET /api/v4/item/user/bastion-ssh-key", `{"ssh_key":"ssh-ed25519 \u001b[2Jgarbage"}`)
	out.Reset()
	if err := Bastion(e, []string{"key"}); err != nil || !strings.Contains(out.String(), "couldn't be read: ssh-ed25519 ?[2Jgarbage...") {
		t.Errorf("unreadable: %v %q", err, out)
	}
}
