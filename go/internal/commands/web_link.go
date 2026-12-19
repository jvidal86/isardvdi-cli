package commands

// 'web link' (bash: web_link) sets up the other computer once: an entry 'isardvdi-peer' in the
// SSH config (through Cloudflare Access with --cloudflare), remembered for 'web pull', 'web push'
// and 'apikey pull', and a test connection. The SSH config is ~/.ssh/config, on Windows
// %USERPROFILE%\.ssh\config (the built-in OpenSSH's). Only our own marked block is replaced;
// the rest of the file is kept byte for byte.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/jvidal86/isardvdi-cli/internal/config"
	"github.com/jvidal86/isardvdi-cli/internal/fsperm"
	"github.com/jvidal86/isardvdi-cli/internal/sanitize"
)

const (
	linkHost  = "isardvdi-peer"
	linkStart = "# isardvdi-cli: the other computer"
	linkEnd   = "# isardvdi-cli end"
	linkUsage = "Usage: isardvdi web link [USER@]HOST [--cloudflare]"
)

// linkDestRe: [USER@]HOST, nothing that could become an ssh option or a second config line.
var linkDestRe = regexp.MustCompile(`^(([A-Za-z0-9][A-Za-z0-9._-]*)@)?([A-Za-z0-9][A-Za-z0-9.-]*)$`)

const cloudflaredURL = "https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/"

// cloudflaredPath finds cloudflared. Linux: on the PATH, or (WSL) Windows' cloudflared.exe.
// Windows: on the PATH, or where its installer puts it.
func cloudflaredPath(e *Env) (string, error) {
	var p string
	var ok bool
	if e.goos() == "windows" {
		var dirs []string
		for _, v := range []string{"ProgramFiles(x86)", "ProgramFiles"} {
			if d := e.Getenv(v); d != "" {
				dirs = append(dirs, filepath.Join(d, "cloudflared", "cloudflared.exe"))
			}
		}
		if p, ok = e.findProgramOr("cloudflared", dirs...); !ok {
			return "", errors.New("cloudflared isn't installed here. Install it (winget install --id Cloudflare.cloudflared):\n" + cloudflaredURL)
		}
	} else if p, ok = e.findProgramOr("cloudflared"); !ok {
		if p, ok = e.findProgramOr("cloudflared.exe"); !ok {
			return "", errors.New("cloudflared isn't installed here (nor cloudflared.exe from Windows). Install it:\n" + cloudflaredURL)
		}
	}
	// ssh needs a full path on Windows (it doesn't search the PATH for a ProxyCommand).
	if e.goos() == runtime.GOOS && !filepath.IsAbs(p) {
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
	}
	// ssh runs the ProxyCommand through a shell (Windows: as a command line): the path goes in
	// double quotes, so it may not hold what a shell expands there, nor %, ssh's own escape.
	bad := "\"%$`\\"
	if e.goos() == "windows" {
		bad = "\"%"
	}
	if strings.ContainsAny(p, bad) || strings.IndexFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return "", fmt.Errorf("Unusual cloudflared path: %s", sanitize.Clean(p))
	}
	return p, nil
}

// linkBlock is our entry in the SSH config.
func linkBlock(user, host, proxy string) string {
	b := linkStart + " for 'isardvdi web pull/push' (isardvdi web link)\nHost " + linkHost + "\n    HostName " + host + "\n"
	if user != "" {
		b += "    User " + user + "\n"
	}
	if proxy != "" {
		b += "    ProxyCommand \"" + proxy + "\" access ssh --hostname %h\n"
	}
	// Ours goes first in the file, and a Host section only ends at the next Host or Match: without
	// "Match all" the user's global lines below it would apply to isardvdi-peer only.
	return b + "Match all\n" + linkEnd + "\n"
}

// withoutLinkBlock is the SSH config without our block(s) and the blank line we put after each.
// Everything else is kept byte for byte (CRLF, no final newline...). A start marker with no end
// marker is refused: the rest of the file is the user's, never guessed at.
func withoutLinkBlock(old string) (string, error) {
	var out strings.Builder
	skip, afterBlock := false, false
	for _, line := range strings.SplitAfter(old, "\n") {
		text := strings.TrimRight(line, "\r\n")
		switch {
		case skip:
			if strings.HasPrefix(text, linkEnd) {
				skip, afterBlock = false, true
			}
			continue
		case strings.HasPrefix(text, linkStart):
			skip = true
			continue
		case afterBlock && text == "" && line != "":
			afterBlock = false
			continue
		}
		afterBlock = false
		out.WriteString(line)
	}
	if skip {
		return "", errors.New("it has the start of isardvdi's entry ('" + linkStart + "') but not its end ('" + linkEnd + "'): fix it by hand, then retry")
	}
	return out.String(), nil
}

func webLink(e *Env, args []string) error {
	dest, cf := "", false
	for _, a := range args {
		switch {
		case a == "--cloudflare":
			cf = true
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("Unknown flag: %s", sanitize.Cell(a))
		case dest != "":
			return errors.New(linkUsage)
		default:
			dest = a
		}
	}
	if dest == "" {
		return errors.New(linkUsage + "   (the computer whose browser you share)")
	}
	m := linkDestRe.FindStringSubmatch(dest)
	if m == nil {
		return fmt.Errorf("Not an SSH destination: %s", sanitize.Cell(dest))
	}
	user, host := m[2], m[3]
	if _, err := e.Config(); err != nil { // checked before anything is written
		return err
	}
	ssh, err := sshProgram(e)
	if err != nil {
		return err
	}
	proxy := ""
	if cf {
		if proxy, err = cloudflaredPath(e); err != nil {
			return err
		}
	}
	home, err := e.home()
	if err != nil {
		return err
	}
	dir := filepath.Join(home, ".ssh")
	cfg := filepath.Join(dir, "config")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	note, err := fsperm.Private(dir) // ssh's own rule: nobody else may write there
	if err != nil {
		return err
	}
	if note != "" {
		e.Notef("%s", note)
	}
	if fi, err := os.Lstat(cfg); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("Refusing to rewrite %s: it is a symlink.", cfg)
	}
	old, err := os.ReadFile(cfg)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	// A file saved by Windows' Notepad may start with a UTF-8 byte order mark: it stays first.
	// A UTF-16 one (PowerShell's '>' writes those) would be corrupted by UTF-8 lines: refused.
	bom, text := "", string(old)
	if strings.HasPrefix(text, "\xef\xbb\xbf") {
		bom, text = text[:3], text[3:]
	}
	if strings.ContainsRune(text, 0) {
		return fmt.Errorf("Not changing %s: it isn't plain text (UTF-16?). Save it as UTF-8, then retry.", cfg)
	}
	rest, err := withoutLinkBlock(text)
	if err != nil {
		return fmt.Errorf("Not changing %s: %v", cfg, err)
	}
	// Ours goes first: ssh uses the first value it finds.
	content := bom + linkBlock(user, host, proxy)
	if rest != "" {
		content += "\n" + rest
	}
	if err := config.WriteFile(cfg, []byte(content)); err != nil {
		return err
	}
	if _, err := webPeer(e, linkHost); err != nil {
		return err
	}
	via := ""
	if cf {
		via = ", through Cloudflare Access"
	}
	fmt.Fprintf(e.Out, "Wrote the SSH entry '%s' (%s%s) to %s.\n", linkHost, dest, via, cfg)
	fmt.Fprintln(e.Out, "Testing the connection (the first time, Cloudflare may open a sign-in page)...")
	c := exec.Command(ssh, "-o", "ConnectTimeout=60", "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "--", linkHost, "true")
	c.Stdin = strings.NewReader("") // nothing to send (a host key question uses the terminal itself)
	if err := e.runChild(c); err != nil {
		return errors.New("The connection failed (see above). Fix it, then try: ssh " + linkHost + " true")
	}
	fmt.Fprintln(e.Out, "Connected. Now: isardvdi web pull  (or: isardvdi web push)")
	return nil
}
