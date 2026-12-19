package commands

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Every registered name is a bash command or alias, with its help.
func TestRegisteredNamesAreBashCommands(t *testing.T) {
	bash := map[string]bool{}
	for _, c := range BashCommands {
		for _, n := range c {
			bash[n] = true
		}
	}
	for n := range Registry {
		if !bash[n] {
			t.Errorf("%s is registered but not in BashCommands", n)
		}
	}
	for _, s := range Specs() {
		if s.Help == "" || !strings.HasPrefix(s.Help, s.Name) {
			t.Errorf("%s: its help must start with its usage line", s.Name)
		}
		if s.Order != HelpOrder(s.Name) {
			t.Errorf("%s: Order must be HelpOrder(%q)", s.Name, s.Name)
		}
	}
}

// BashCommands must list exactly the commands of ../bin/isardvdi's dispatcher (the parity
// checklist), so a command added to bash shows up here as not ported.
func TestBashCommandsMatchTheBashDispatcher(t *testing.T) {
	src, err := os.ReadFile("../../../bin/isardvdi")
	if err != nil {
		t.Skip("bash version not found:", err)
	}
	s := strings.ReplaceAll(string(src), "\r\n", "\n") // a Windows checkout has CRLF
	i := strings.LastIndex(s, "\ncase \"$cmd\" in\n")
	if i < 0 {
		t.Fatal("dispatcher not found in bin/isardvdi")
	}
	want := map[string]bool{}
	re := regexp.MustCompile(`(?m)^    ([a-z][a-zA-Z|-]*)\)`)
	for _, m := range re.FindAllStringSubmatch(s[i:], -1) {
		for _, n := range strings.Split(m[1], "|") {
			want[n] = true
		}
	}
	got := map[string]bool{"version": true, "--version": true, "-V": true, "help": true, "-h": true, "--help": true} // handled by main
	for _, c := range BashCommands {
		for _, n := range c {
			got[n] = true
		}
	}
	for n := range want {
		if !got[n] {
			t.Errorf("bash has %q, BashCommands doesn't", n)
		}
	}
	for n := range got {
		if !want[n] {
			t.Errorf("BashCommands has %q, bash doesn't", n)
		}
	}
}

func TestHooksSkipVPNStatusAndNoHooksCommands(t *testing.T) {
	saved := hooks
	t.Cleanup(func() { hooks = saved })
	var ran []string
	hooks = nil
	registerHook(1, func(e *Env, name string, args []string) { ran = append(ran, name) })
	RunHooks(&Env{}, "vpn", []string{"status", "--json"})
	RunHooks(&Env{}, "init", nil)
	RunHooks(&Env{}, "vpn", []string{"up"})
	RunHooks(&Env{}, "list", nil)
	if strings.Join(ran, " ") != "vpn list" {
		t.Errorf("hooks ran for: %v", ran)
	}
}
