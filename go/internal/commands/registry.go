package commands

import (
	"fmt"
	"sort"
)

// Command is one isardvdi command.
type Command func(e *Env, args []string) error

// Spec is one command as the user sees it. Each command file registers its own in an init(), so
// files never need to touch a shared list.
type Spec struct {
	Name    string
	Aliases []string
	Order   int    // position in the help, following the bash help (see BashCommands)
	Help    string // the help block, as in the bash help: usage line(s), then the description
	Run     Command
	// NoHooks: the Before hooks don't run for it (bash: init, login, apikey, forget, update,
	// version; and "vpn status", which a hook checks for itself).
	NoHooks bool
}

// Registry maps every command name and alias to its implementation.
var Registry = map[string]Command{}

var specs = map[string]Spec{}

// register adds a command. A name registered twice is a programming error.
func register(s Spec) {
	for _, n := range append([]string{s.Name}, s.Aliases...) {
		if _, dup := Registry[n]; dup {
			panic("command registered twice: " + n)
		}
		Registry[n] = s.Run
	}
	specs[s.Name] = s
}

// Specs are the registered commands in help order.
func Specs() []Spec {
	out := make([]Spec, 0, len(specs))
	for _, s := range specs {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Order < out[j].Order })
	return out
}

// Lookup is the spec of a command name or alias.
func Lookup(name string) (Spec, bool) {
	for _, s := range specs {
		if s.Name == name {
			return s, true
		}
		for _, a := range s.Aliases {
			if a == name {
				return s, true
			}
		}
	}
	return Spec{}, false
}

// Hook runs before a command (bash: apikey_auto_renew, apikey_expiry_warning, update_notice).
// It must never stop the command: it only notes things on stderr.
type Hook func(e *Env, name string, args []string)

var hooks []struct {
	order int
	run   Hook
}

// registerHook adds a hook; lower order runs first.
func registerHook(order int, h Hook) {
	hooks = append(hooks, struct {
		order int
		run   Hook
	}{order, h})
	sort.SliceStable(hooks, func(i, j int) bool { return hooks[i].order < hooks[j].order })
}

// RunHooks runs the Before hooks for a command, unless its spec opts out.
func RunHooks(e *Env, name string, args []string) {
	if s, ok := Lookup(name); ok && s.NoHooks {
		return
	}
	// The tray asks "vpn status" each time its menu opens: no network, no notes (as bash).
	if name == "vpn" && len(args) > 0 && args[0] == "status" {
		return
	}
	for _, h := range hooks {
		h.run(e, name, args)
	}
}

// BashCommands is every command and alias of the bash version, in its help order: the parity
// checklist. Help order is index*10.
var BashCommands = [][]string{
	{"init"}, {"login"}, {"list", "ls"}, {"status"}, {"start"}, {"stop"}, {"rename"}, {"extend"},
	{"viewer", "spice"}, {"ssh"}, {"tunnel", "forward"}, {"vpn"}, {"vpn-config"},
	{"vpn-reload", "vpn-restart"}, {"deployments", "deps"}, {"students"}, {"deployment", "dep"},
	{"bastion"}, {"web"}, {"schedule", "schedules", "sched"}, {"console"}, {"apikey", "api-key"},
	{"media"}, {"template", "templates"}, {"update", "self-update", "upgrade"}, {"get"},
	{"forget"},
}

// HelpOrder is the help position of a bash command name.
func HelpOrder(name string) int {
	for i, c := range BashCommands {
		if c[0] == name {
			return (i + 1) * 10
		}
	}
	panic(fmt.Sprintf("not a bash command: %s", name))
}

// NotPorted lists the commands (and aliases) of the bash version that this build doesn't have.
func NotPorted() []string {
	var out []string
	for _, c := range BashCommands {
		for _, n := range c {
			if _, ok := Registry[n]; !ok {
				out = append(out, n)
			}
		}
	}
	return out
}
