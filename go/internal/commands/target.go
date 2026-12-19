package commands

import (
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jvidal86/isardvdi-cli/internal/api"
	"github.com/jvidal86/isardvdi-cli/internal/jsonx"
	"github.com/jvidal86/isardvdi-cli/internal/match"
	"github.com/jvidal86/isardvdi-cli/internal/sanitize"
	"github.com/jvidal86/isardvdi-cli/internal/validate"
)

// target is the desktop a command acts on: <desktop> (yours, by name or id; any id works) or
// <deployment> <student> (a student's desktop in a deployment you own).
type target struct {
	ID   string
	Dep  string // the deployment it was found in, else ""
	Own  bool   // one of your own desktops
	Name string // for messages; may be ""
}

// errUsage: wrong number of arguments; the caller prints its usage line.
var errUsage = errors.New("usage")

// list GETs path and returns the array under key (or the answer itself when it is an array).
func (e *Env) list(path, key, what string) ([]any, error) {
	c, err := e.API()
	if err != nil {
		return nil, err
	}
	body, err := c.Call("GET", path, nil)
	if err != nil {
		return nil, err
	}
	v, err := jsonx.Parse(body)
	if err != nil {
		return nil, fmt.Errorf("Unexpected answer from the server (not a list of %s).", what)
	}
	if obj, ok := v.(*jsonx.Object); ok {
		v = obj.Get(key)
		if v == nil {
			return []any{}, nil
		}
	}
	l, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("Unexpected answer from the server (not a list of %s).", what)
	}
	return l, nil
}

func (e *Env) deploymentDesktops(dep string) ([]any, error) {
	return e.list("/api/v4/item/deployment/"+dep+"/videowall", "desktops", "desktops")
}

// byID is the item of l whose id is id, or nil.
func byID(l []any, id string) *jsonx.Object {
	for _, it := range l {
		if m, ok := it.(*jsonx.Object); ok && m.Get("id") == id {
			return m
		}
	}
	return nil
}

func (e *Env) resolveTarget(args []string) (*target, error) {
	t := &target{}
	var own []any
	var err error
	switch len(args) {
	case 1:
		if own, err = e.desktops(); err != nil {
			return nil, err
		}
		if validate.UUID(args[0]) {
			t.ID = args[0]
			if byID(own, t.ID) == nil {
				e.bastionAlias(t, own)
			}
		} else if t.ID, err = match.ByName("desktop", own, args[0], "name", validate.UUID); err != nil {
			return nil, err
		}
	case 2:
		if validate.UUID(args[0]) {
			t.Dep = args[0]
		} else {
			deps, err := e.list("/api/v4/items/deployments", "deployments", "deployments")
			if err != nil {
				return nil, err
			}
			if t.Dep, err = match.ByName("deployment", deps, args[0], "name", validate.UUID); err != nil {
				return nil, err
			}
		}
		students, err := e.deploymentDesktops(t.Dep)
		if err != nil {
			return nil, err
		}
		if t.ID, err = match.ByName("student desktop", students, args[1], "user_name", validate.UUID); err != nil {
			return nil, err
		}
		if own, err = e.desktops(); err != nil {
			return nil, err
		}
	default:
		return nil, errUsage
	}
	if !validate.UUID(t.ID) {
		return nil, fmt.Errorf("Invalid desktop id: %s", sanitize.Clean(t.ID))
	}
	if m := byID(own, t.ID); m != nil {
		t.Own = true
		t.Name = jsonx.String(m.Get("name"))
	}
	return t, nil
}

// bastionAlias: an id that isn't one of your desktops may be a desktop's bastion SSH id (the user
// of "ssh <id>@bastion...", in ~/.ssh/config). With it the server answers 403
// not_enough_rights_desktop, which reads like a permissions problem: use that desktop's id
// instead and say so. Best effort: any error leaves the id as it is.
func (e *Env) bastionAlias(t *target, own []any) {
	l, err := e.list("/api/v4/items/bastions", "bastions", "bastions")
	if err != nil {
		return
	}
	b := byID(l, t.ID)
	if b == nil {
		return
	}
	d := jsonx.String(b.Get("desktop_id"))
	if !validate.UUID(d) {
		return
	}
	name := d
	if m := byID(own, d); m != nil && jsonx.String(m.Get("name")) != "" {
		name = jsonx.String(m.Get("name"))
	}
	e.Notef("%s is the bastion SSH id of desktop \"%s\"; using its desktop id %s.", t.ID, sanitize.Clean(name), d)
	t.ID = d
}

// now is the target's current record (state and IP). Your own desktops come from your list; a
// student's from its deployment's list (get-info reports no IP for them). A student's desktop
// given by id alone has no known deployment: get-info then gives its state only.
func (e *Env) now(t *target) (*jsonx.Object, error) {
	var l []any
	var err error
	switch {
	case t.Own:
		l, err = e.desktops()
	case t.Dep != "":
		l, err = e.deploymentDesktops(t.Dep)
	default:
		c, err := e.API()
		if err != nil {
			return nil, err
		}
		body, err := c.Call("GET", "/api/v4/item/desktop/"+t.ID+"/get-info", nil)
		if err != nil {
			return nil, err
		}
		v, _ := jsonx.Parse(body)
		m, _ := v.(*jsonx.Object)
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	return byID(l, t.ID), nil
}

// state and ip of a desktop record, cleaned on the way in: the state is shown to the user, the
// IP reaches ssh. Unknown: "unknown" and "null", as in the bash version.
func state(d *jsonx.Object) string {
	if d == nil {
		return "unknown"
	}
	if s := sanitize.Clean(jsonx.String(d.Get("status"))); s != "" {
		return s
	}
	return "unknown"
}

func ip(d *jsonx.Object) string {
	if d != nil {
		if s, ok := d.Get("ip").(string); ok && validate.IPv4(s) {
			return s
		}
	}
	return "null"
}

// errStartTimeout: the desktop didn't get there in time.
var errStartTimeout = errors.New("timeout")

func (e *Env) sleep(d time.Duration) {
	if e.Sleep != nil {
		e.Sleep(d)
		return
	}
	time.Sleep(d)
}

// startTimeout is ISARDVDI_START_TIMEOUT (seconds), default 180.
func (e *Env) startTimeout() (time.Duration, error) {
	v := e.Getenv("ISARDVDI_START_TIMEOUT")
	if v == "" {
		return 180 * time.Second, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 86400 {
		return 0, fmt.Errorf("ISARDVDI_START_TIMEOUT must be a number of seconds (got %s)", sanitize.Clean(v))
	}
	return time.Duration(n) * time.Second, nil
}

// waitStarted waits until the target is Started (and has an IP if needIP) and returns the IP
// ("null" if none). A temporary failure (no answer, HTTP 5xx) is waited out; any other error
// (rejected key, failed sign-in, 4xx) ends the wait, since repeating it would only repeat it.
func (e *Env) waitStarted(t *target, timeout time.Duration, needIP bool) (string, error) {
	start := e.Now()
	shown := -10 * time.Second
	last := ""
	for {
		el := e.Now().Sub(start)
		if el >= timeout {
			return "", errStartTimeout
		}
		d, err := e.now(t)
		var he *api.HTTPError
		if err != nil && !(errors.As(err, &he) && he.Temporary()) {
			return "", err
		}
		s, addr := state(d), ip(d)
		if s == "Started" && (!needIP || addr != "null") {
			return addr, nil
		}
		if s != last || el-shown >= 10*time.Second {
			fmt.Fprintf(e.Err, "  [%3ds/%ds] state=%s ip=%s\n", int(el.Seconds()), int(timeout.Seconds()), s, addr)
			last, shown = s, el
		}
		e.sleep(time.Second)
	}
}
