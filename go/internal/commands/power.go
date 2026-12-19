package commands

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jvidal86/isardvdi-cli/internal/sanitize"
)

// Start starts a desktop and waits until it is up.
func Start(e *Env, args []string) error {
	t, err := e.resolveTarget(args)
	if errors.Is(err, errUsage) {
		return errors.New("Usage: isardvdi start <desktop> | <deployment> <student>")
	}
	if err != nil {
		return err
	}
	timeout, err := e.startTimeout()
	if err != nil {
		return err
	}
	c, err := e.API()
	if err != nil {
		return err
	}
	if _, err := c.Call("PUT", "/api/v4/item/desktop/"+t.ID+"/start", nil); err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "Start requested for %s; waiting up to %d s ...\n", t.ID, int(timeout.Seconds()))
	// Your own desktops are reached over your VPN: wait for the IP. A student's isn't (the VPN
	// only reaches your own desktops), and its IP depends on the student's setup: wait for
	// Started only.
	addr, err := e.waitStarted(t, timeout, t.Own)
	if errors.Is(err, errStartTimeout) {
		return fmt.Errorf("Timed out after %d s. Check 'isardvdi status' or set ISARDVDI_START_TIMEOUT=300.", int(timeout.Seconds()))
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "Started: ip=%s\n", addr)
	return nil
}

// Stop asks the server to stop a desktop. --force asks twice (the second request turns a
// guest shutdown into a power-off).
func Stop(e *Env, args []string) error {
	force := false
	var pos []string
	for _, a := range args {
		switch {
		case a == "--force":
			force = true
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("Unknown flag: %s", sanitize.Clean(a))
		default:
			pos = append(pos, a)
		}
	}
	t, err := e.resolveTarget(pos)
	if errors.Is(err, errUsage) {
		return errors.New("Usage: isardvdi stop [--force] <desktop> | <deployment> <student>")
	}
	if err != nil {
		return err
	}
	c, err := e.API()
	if err != nil {
		return err
	}
	path := "/api/v4/item/desktop/" + t.ID + "/stop"
	if _, err := c.Call("PUT", path, nil); err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "Stop requested for %s\n", t.ID)
	if force {
		e.sleep(500 * time.Millisecond)
		c.Call("PUT", path, nil) // the first one may have done it already
		fmt.Fprintln(e.Out, "Force-stop re-issued")
	}
	return nil
}

func init() {
	register(Spec{Name: "start", Order: HelpOrder("start"), Run: Start,
		Help: `start <desktop> | <deployment> <student>
    Start a desktop and wait until it reaches state "Started" with an IP (a student's:
    "Started" only). See ISARDVDI_START_TIMEOUT.`})
	register(Spec{Name: "stop", Order: HelpOrder("stop"), Run: Stop,
		Help: `stop [--force] <desktop> | <deployment> <student>
    Stop a desktop. --force re-issues stop after 0.5 s (a power-off).`})
}
