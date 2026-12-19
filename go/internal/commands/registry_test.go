package commands

import (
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
