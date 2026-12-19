package commands

// The SSH link to the teacher's other computer (bash: web_peer and peer_ssh). 'web link' sets it
// up and remembers it as WEB_PEER in the config file; 'apikey pull' uses it here, and the web
// command ('web pull', 'web push') is meant to reuse webPeer and peerSSH as they are.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/jvidal86/isardvdi-cli/internal/config"
	"github.com/jvidal86/isardvdi-cli/internal/sanitize"
)

// peerRe is an SSH destination: [USER@]HOST or a Host of ~/.ssh/config. It can't start with
// '-', so it never becomes an option of ssh.
var peerRe = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*@)?[A-Za-z0-9][A-Za-z0-9._-]*$`)

// peerWords are the only commands peerSSH runs on the other computer.
var peerWords = map[string]bool{"web token": true, "web receive": true, "apikey print": true}

// peerRemote is the remote shell command before the words: the other computer's isardvdi
// (~/.local/bin first, where install.sh puts it), with its desktop session's bus so it can read
// its keyring (where the API key and the browser's cookie key are). Same text as bin/isardvdi.
// It is POSIX shell: the other computer must be a Linux (or other Unix) one.
const peerRemote = `p="$HOME/.local/bin/isardvdi"; [ -x "$p" ] || p=isardvdi; DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=/run/user/$(id -u)/bus}" exec "$p" `

// savedWebPeer is WEB_PEER from the config file ("" if none). config.Config doesn't keep it, so
// it is read here.
func savedWebPeer(e *Env) (string, error) {
	b, err := os.ReadFile(config.File(e.Dir))
	if err != nil {
		if os.IsNotExist(err) {
			return "", config.ErrNoConfig
		}
		return "", err
	}
	peer := ""
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "WEB_PEER="); ok {
			if peer, err = config.Unquote(v); err != nil {
				return "", fmt.Errorf("%s: WEB_PEER: %v", config.File(e.Dir), err)
			}
		}
	}
	if peer != "" && !peerRe.MatchString(peer) {
		return "", fmt.Errorf("%s: WEB_PEER is not an SSH destination: %s", config.File(e.Dir), sanitize.Cell(peer))
	}
	return peer, nil
}

// webPeer is the other computer: from (--from/--to), remembered if new, else the remembered
// one; "" if there is none yet.
func webPeer(e *Env, from string) (string, error) {
	saved, err := savedWebPeer(e)
	if err != nil {
		return "", err
	}
	if from == "" {
		return saved, nil
	}
	if !peerRe.MatchString(from) {
		return "", fmt.Errorf("Not an SSH destination: %s (use USER@HOST or a Host from ~/.ssh/config).", sanitize.Cell(from))
	}
	if from != saved {
		if err := rememberWebPeer(e, from); err != nil {
			return "", err
		}
		e.Notef("Remembered the other computer: %s", from)
	}
	return from, nil
}

// rememberWebPeer rewrites the config file with WEB_PEER=peer, keeping every other line.
func rememberWebPeer(e *Env, peer string) error {
	file := config.File(e.Dir)
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	q, err := config.Quote(peer)
	if err != nil {
		return err
	}
	var out []string
	for _, line := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "WEB_PEER=") {
			out = append(out, line)
		}
	}
	out = append(out, "WEB_PEER="+q)
	return config.WriteFile(file, []byte(strings.Join(out, "\n")+"\n"))
}

// sshProgram finds OpenSSH's client: on the PATH, or on Windows the built-in one
// (%SystemRoot%\System32\OpenSSH\ssh.exe, an optional feature that is on by default).
func sshProgram(e *Env) (string, error) {
	if p, err := e.lookPath("ssh"); err == nil {
		return p, nil
	}
	if e.goos() == "windows" {
		if root := e.Getenv("SystemRoot"); root != "" {
			p := filepath.Join(root, "System32", "OpenSSH", "ssh.exe")
			if _, err := os.Stat(p); err == nil {
				return p, nil
			}
		}
		return "", errors.New("ssh not found. Turn on Windows' OpenSSH client: Settings > System > Optional features > OpenSSH Client.")
	}
	return "", errors.New("ssh not found. Install the OpenSSH client (sudo apt install openssh-client).")
}

// peerSSH runs `isardvdi WORDS` on the other computer over SSH (fixed words only, see peerWords),
// with stdin and stdout as the SSH pipe (stdin nil: nothing). ssh's own messages go to stderr.
// No agent or X11 forwarding: the other computer must not reach back into this one.
func peerSSH(e *Env, peer, words string, stdin io.Reader, stdout io.Writer) error {
	if !peerWords[words] {
		return fmt.Errorf("Internal error: peerSSH %q", words)
	}
	if !peerRe.MatchString(peer) {
		return fmt.Errorf("Not an SSH destination: %s", sanitize.Cell(peer))
	}
	ssh, err := sshProgram(e)
	if err != nil {
		return err
	}
	c := exec.Command(ssh, "-T", "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "--", peer, peerRemote+words)
	c.Stdin, c.Stdout, c.Stderr = stdin, stdout, e.Err
	return e.run(c)
}

// peerOutput runs peerSSH and returns what the other computer wrote (at most 1 MiB).
func peerOutput(e *Env, peer, words string) (string, error) {
	var out limitedBuffer
	out.max = 1 << 20
	err := peerSSH(e, peer, words, nil, &out)
	return out.String(), err
}

// limitedBuffer keeps the first max bytes written and fails after that.
type limitedBuffer struct {
	bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.max {
		return 0, errors.New("too much output")
	}
	return b.Buffer.Write(p)
}
