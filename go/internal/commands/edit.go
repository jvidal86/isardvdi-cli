package commands

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jvidal86/isardvdi-cli/internal/api"
	"github.com/jvidal86/isardvdi-cli/internal/jsonx"
	"github.com/jvidal86/isardvdi-cli/internal/sanitize"
	"github.com/jvidal86/isardvdi-cli/internal/validate"
)

// Rename renames one of your desktops. The server only edits a stopped (or failed) desktop:
// --restart stops a running one, renames it and starts it again. A desktop that was already
// stopped stays stopped.
func Rename(e *Env, args []string) error {
	restart := false
	var pos []string
	for _, a := range args {
		switch {
		case a == "--restart":
			restart = true
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("Unknown flag: %s", sanitize.Clean(a))
		default:
			pos = append(pos, a)
		}
	}
	if len(pos) > 2 {
		return errors.New("Too many arguments")
	}
	if len(pos) < 2 {
		return errors.New("Usage: isardvdi rename <name|id> <new-name> [--restart]")
	}
	name := pos[1]
	if !validate.Name(name) {
		return fmt.Errorf("Invalid name \"%s\": 4-50 letters, digits, spaces, . _ -", sanitize.Clean(name))
	}
	timeout, err := e.startTimeout()
	if err != nil {
		return err
	}
	t, err := e.resolveTarget(pos[:1])
	if err != nil {
		return err
	}
	c, err := e.API()
	if err != nil {
		return err
	}
	d, err := e.now(t)
	if err != nil {
		return err
	}
	if d == nil {
		return fmt.Errorf("Desktop %s not found", t.ID)
	}
	base := "/api/v4/item/desktop/" + t.ID
	if s := state(d); s == "Stopped" || s == "Failed" {
		restart = false
	} else {
		if !restart {
			return fmt.Errorf("Desktop is %s; IsardVDI only renames a stopped desktop.\nStop it first (isardvdi stop %s), or add --restart.", s, t.ID)
		}
		if _, err := c.Call("PUT", base+"/stop", nil); err != nil {
			return err
		}
		e.Notef("Stopping %s ...", t.ID)
		if err := e.waitStopped(t, s, timeout); errors.Is(err, errStartTimeout) {
			return fmt.Errorf("Timed out after %d s waiting for %s to stop; nothing was renamed.", int(timeout.Seconds()), t.ID)
		} else if err != nil {
			return err
		}
	}
	body, err := json.Marshal(map[string]string{"name": name})
	if err != nil {
		return err
	}
	if _, err := c.Call("PUT", base+"/edit", body); err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "Renamed %s to \"%s\".\n", t.ID, name)
	if !restart {
		return nil
	}
	if _, err := c.Call("PUT", base+"/start", nil); err != nil {
		return err
	}
	addr, err := e.waitStarted(t, timeout, t.Own)
	if errors.Is(err, errStartTimeout) {
		return fmt.Errorf("Renamed, but it isn't Started after %d s. Check: isardvdi status %s", int(timeout.Seconds()), t.ID)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "Started again: ip=%s\n", addr)
	return nil
}

// waitStopped polls every 2 s until the target is Stopped or Failed. s is its last known state.
// As in waitStarted, a temporary failure is waited out and any other error ends the wait.
func (e *Env) waitStopped(t *target, s string, timeout time.Duration) error {
	start := e.Now()
	for s != "Stopped" && s != "Failed" {
		if e.Now().Sub(start) >= timeout {
			return errStartTimeout
		}
		e.sleep(2 * time.Second)
		d, err := e.now(t)
		var he *api.HTTPError
		if err != nil && !(errors.As(err, &he) && he.Temporary()) {
			return err
		}
		s = state(d)
	}
	return nil
}

// extendRefused: what each description_code of a refused extend-timeout means (the portal's
// SchedulerHelper.extend_desktop_timeout).
var extendRefused = map[string]string{
	"desktop_not_started":            "the desktop is not started.",
	"desktop_no_scheduled_shutdown":  "this desktop has no auto-shutdown timer.",
	"desktop_no_timeout_rule":        "no auto-shutdown rule applies to this desktop.",
	"desktop_extend_not_allowed":     "extending is disabled by the administrator's policy.",
	"desktop_max_extensions_reached": "the maximum number of extensions has been used.",
	"desktop_extend_time_too_short":  "the portal's extension time is set shorter than its shutdown warnings, so it refuses every extension. Ask the administrator.",
}

// Extend postpones a started desktop's automatic shutdown by the time the portal allows.
func Extend(e *Env, args []string) error {
	t, err := e.resolveTarget(args)
	if errors.Is(err, errUsage) {
		return errors.New("Usage: isardvdi extend <desktop> | <deployment> <student>")
	}
	if err != nil {
		return err
	}
	c, err := e.API()
	if err != nil {
		return err
	}
	if _, err := c.Call("PUT", "/api/v4/item/desktop/"+t.ID+"/extend-timeout", nil); err != nil {
		if why, ok := extendRefused[api.ErrorCode(err)]; ok {
			return errors.New("Can't extend: " + why)
		}
		return fmt.Errorf("Couldn't extend the auto-shutdown timer. %w", err)
	}
	// The answer holds only the id: the new time is in the desktop's record.
	if when := e.shutdownTime(t); when != "" {
		fmt.Fprintf(e.Out, "Auto-shutdown extended: %s\n", when)
	} else {
		fmt.Fprintf(e.Out, "Auto-shutdown extended for %s\n", t.ID)
	}
	return nil
}

// shutdownTime is the target's scheduled.shutdown in local time ("2006-01-02 15:04"), or "" if
// it can't be read. The portal writes it as "%Y-%m-%dT%H:%M%z" (UTC).
func (e *Env) shutdownTime(t *target) string {
	d, err := e.now(t)
	if err != nil || d == nil {
		return ""
	}
	sch, ok := d.Get("scheduled").(*jsonx.Object)
	if !ok {
		return ""
	}
	s, ok := sch.Get("shutdown").(string)
	if !ok {
		return ""
	}
	for _, layout := range []string{"2006-01-02T15:04-0700", "2006-01-02T15:04:05-0700", time.RFC3339} {
		if at, err := time.Parse(layout, s); err == nil {
			return at.In(e.Now().Location()).Format("2006-01-02 15:04")
		}
	}
	return ""
}

func init() {
	register(Spec{Name: "rename", Order: HelpOrder("rename"), Run: Rename,
		Help: `rename <name|id> <new-name> [--restart]
    Rename a desktop (4-50 letters, digits, spaces, . _ -). IsardVDI only edits a stopped
    desktop: --restart stops a running one, renames it and starts it again.`})
	register(Spec{Name: "extend", Order: HelpOrder("extend"), Run: Extend,
		Help: `extend <desktop> | <deployment> <student>
    Postpone a started desktop's automatic shutdown and print the new time (as the
    portal's "extend" button).`})
}
