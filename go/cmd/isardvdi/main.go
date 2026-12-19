// isardvdi: command-line control of IsardVDI virtual desktops. One program for Linux and Windows.
package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/jvidal86/isardvdi-cli/internal/api"
	"github.com/jvidal86/isardvdi-cli/internal/commands"
	"github.com/jvidal86/isardvdi-cli/internal/sanitize"
)

// Set at build time: -ldflags "-X main.version=1.2.3 -X main.commit=abc1234".
var (
	version = "dev"
	commit  = "unknown"
)

const exitTemporary = 75 // EX_TEMPFAIL: worth retrying (no answer, or a server error)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	commands.BuildVersion, commands.BuildCommit = version, commit
	if len(args) == 0 {
		args = []string{"help"}
	}
	name, rest := args[0], args[1:]
	switch name {
	case "version", "--version", "-V":
		fmt.Printf("isardvdi %s (%s, %s/%s)\n", version, commit, runtime.GOOS, runtime.GOARCH)
		return 0
	case "help", "-h", "--help":
		help()
		return 0
	}
	env, err := commands.NewEnv()
	if err != nil {
		return fail(err)
	}
	cmd, ok := commands.Registry[name]
	if !ok {
		for _, n := range commands.NotPorted() {
			if n == name {
				fmt.Fprintf(os.Stderr, "isardvdi %s is not in this build yet (it is in the bash version).\n", sanitize.Clean(name))
				return 2
			}
		}
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", sanitize.Clean(name))
		help()
		return 1
	}
	commands.RunHooks(env, name, rest)
	if err := cmd(env, rest); err != nil {
		return fail(err)
	}
	return 0
}

func fail(err error) int {
	var xe *commands.ExitError
	if errors.As(err, &xe) {
		if xe.Msg != "" {
			fmt.Fprintln(os.Stderr, xe.Msg)
		}
		return xe.Code
	}
	fmt.Fprintln(os.Stderr, err)
	var he *api.HTTPError
	if errors.As(err, &he) && he.Temporary() {
		return exitTemporary
	}
	return 1
}

func help() {
	fmt.Print(`isardvdi - command-line control of IsardVDI virtual desktops (one program for Linux and Windows)

USAGE
    isardvdi <command> [arguments]

COMMANDS
`)
	for _, s := range commands.Specs() {
		lines := strings.Split(s.Help, "\n")
		fmt.Printf("    %s\n", lines[0])
		for _, l := range lines[1:] {
			fmt.Printf("    %s\n", l)
		}
	}
	fmt.Print(`    version, --version
        This program's version.
    help, -h, --help
        This help.
`)
	if np := commands.NotPorted(); len(np) > 0 {
		fmt.Printf("\nNOT YET (still in the bash version)\n    %s\n", strings.Join(np, ", "))
	}
	fmt.Print(helpFooter)
}
