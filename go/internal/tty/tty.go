// Package tty asks the user a question on the terminal itself, not on stdin (which may be a pipe
// or a file), as the bash version's confirm() does with /dev/tty.
package tty

import (
	"bufio"
	"errors"
	"fmt"
	"strings"
)

// ErrNoTerminal: there is no terminal to ask on (a timer, a pipe without a console).
var ErrNoTerminal = errors.New("No terminal to confirm on: add -y.")

// Confirm asks question [y/N] and is true for an answer starting with y or s (sí).
func Confirm(question string) (bool, error) {
	in, out, err := open()
	if err != nil {
		return false, ErrNoTerminal
	}
	defer in.Close()
	defer out.Close()
	fmt.Fprintf(out, "%s [y/N] ", question)
	ans, _ := bufio.NewReader(in).ReadString('\n')
	ans = strings.TrimSpace(ans)
	return ans != "" && strings.ContainsAny(ans[:1], "yYsS"), nil
}

// ReadLine asks prompt on the terminal and returns the line typed (no echo if secret).
func ReadLine(prompt string, secret bool) (string, error) {
	in, out, err := open()
	if err != nil {
		return "", ErrNoTerminal
	}
	defer in.Close()
	defer out.Close()
	fmt.Fprint(out, prompt)
	if secret {
		b, err := readPassword(in)
		fmt.Fprintln(out)
		return strings.TrimSpace(string(b)), err
	}
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
