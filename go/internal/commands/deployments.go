package commands

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jvidal86/isardvdi-cli/internal/api"
	"github.com/jvidal86/isardvdi-cli/internal/jsonx"
	"github.com/jvidal86/isardvdi-cli/internal/match"
	"github.com/jvidal86/isardvdi-cli/internal/sanitize"
	"github.com/jvidal86/isardvdi-cli/internal/validate"
)

// ---- shared by deployments, students, deployment, bastion (and schedule) ----------------------

// deploymentList is the list of deployments you own or co-own.
func (e *Env) deploymentList() ([]any, error) {
	return e.list("/api/v4/items/deployments", "deployments", "deployments")
}

// findDeployment: a UUID as it is, else the one deployment whose name contains query.
func (e *Env) findDeployment(query string) (string, error) {
	if validate.UUID(query) {
		return query, nil
	}
	deps, err := e.deploymentList()
	if err != nil {
		return "", err
	}
	return match.ByName("deployment", deps, query, "name", validate.UUID)
}

// jqLower is jq's `(. // "") | tostring | ascii_downcase`: any value as lower-case text.
func jqLower(v any) string {
	if v == nil || v == false {
		return ""
	}
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 32
		}
		return r
	}, jsonx.String(v))
}

// jqHasText: the value contains q, case-insensitively (the bash version's has_text).
func jqHasText(v any, q string) bool { return strings.Contains(jqLower(v), jqLower(q)) }

// asObjects checks that every item of a server list is a JSON object.
func asObjects(l []any, what string) ([]*jsonx.Object, error) {
	out := make([]*jsonx.Object, 0, len(l))
	for _, it := range l {
		m, ok := it.(*jsonx.Object)
		if !ok {
			return nil, fmt.Errorf("Unexpected answer from the server (not a list of %s).", what)
		}
		out = append(out, m)
	}
	return out, nil
}

// printColumns prints rows as columns two spaces apart (the bash version's column -t), every cell
// cleaned to one line.
func printColumns(w interface{ Write([]byte) (int, error) }, rows [][]string) error {
	tw := tabwriter.NewWriter(w, 0, 8, 2, ' ', 0)
	for _, r := range rows {
		for i, c := range r {
			r[i] = sanitize.Cell(c)
		}
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	return tw.Flush()
}

// ---- deployments, students ------------------------------------------------------------------

// Deployments lists the deployments you own or co-own.
func Deployments(e *Env, args []string) error {
	l, err := e.deploymentList()
	if err != nil {
		return err
	}
	deps, err := asObjects(l, "deployments")
	if err != nil {
		return err
	}
	rows := [][]string{{"NAME", "USERS", "DESKTOPS", "STARTED", "ROLE", "ID"}}
	for _, d := range deps {
		role := "owner"
		if jsonx.Truthy(d.Get("co_owner")) {
			role = "co-owner"
		}
		rows = append(rows, []string{jsonx.String(d.Get("name")), jsonx.String(d.Get("total_users")),
			jsonx.String(d.Get("total_desktops")), jsonx.String(d.Get("started_desktops")), role,
			jsonx.String(d.Get("id"))})
	}
	return printColumns(e.Out, rows)
}

// Students lists a deployment's desktops: student, group, state, IP, desktop id.
func Students(e *Env, args []string) error {
	if len(args) < 1 {
		return errors.New("Usage: isardvdi students <deployment>")
	}
	dep, err := e.findDeployment(args[0])
	if err != nil {
		return err
	}
	l, err := e.deploymentDesktops(dep)
	if err != nil {
		return err
	}
	ds, err := asObjects(l, "desktops")
	if err != nil {
		return err
	}
	sort.SliceStable(ds, func(i, j int) bool { return jqLower(ds[i].Get("user_name")) < jqLower(ds[j].Get("user_name")) })
	rows := [][]string{{"STUDENT", "GROUP", "STATE", "IP", "DESKTOP ID"}}
	for _, d := range ds {
		rows = append(rows, []string{jsonx.String(d.Get("user_name")), jsonx.String(d.Get("group_name")),
			jsonx.String(d.Get("status")), jsonx.String(jsonx.Or(d.Get("ip"), "-")), jsonx.String(d.Get("id"))})
	}
	return printColumns(e.Out, rows)
}

// ---- deployment start|stop|extend: a whole class at once -------------------------------------

// deploymentsMatching: every deployment whose id is one of the queries or whose name contains
// one (case-insensitive). A query that matches nothing is an error; several matches are fine
// (the caller lists them before acting). A query that is an id (as the schedules store) picks
// that deployment only, never one whose name happens to contain it.
func (e *Env) deploymentsMatching(queries []string) ([]*jsonx.Object, error) {
	l, err := e.deploymentList()
	if err != nil {
		return nil, err
	}
	all, err := asObjects(l, "deployments")
	if err != nil {
		return nil, err
	}
	hit := func(d *jsonx.Object, q string) bool {
		return d.Get("id") == q || (!validate.UUID(q) && jqHasText(d.Get("name"), q))
	}
	for _, q := range queries {
		found := false
		for _, d := range all {
			if hit(d, q) {
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("No deployment matches \"%s\". See: isardvdi deployments", sanitize.Clean(q))
		}
	}
	var out []*jsonx.Object
	for _, d := range all {
		for _, q := range queries {
			if hit(d, q) {
				// Ids go into URLs.
				if id, ok := d.Get("id").(string); !ok || !validate.UUID(id) {
					return nil, errors.New("The server returned an invalid deployment id.")
				}
				out = append(out, d)
				break
			}
		}
	}
	return out, nil
}

const deploymentUsage = `Usage: isardvdi deployment start|stop|extend <deployment>... [--group NAME]... [-y]
       (stop also takes --force; start and stop take --wait)`

// Deployment: deployment start|stop|extend ..., or (list | nothing) the deployments.
func Deployment(e *Env, args []string) error {
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "start", "stop", "extend":
		_, _, err := e.deploymentBulk(sub, args)
		return err
	case "list", "":
		return Deployments(e, nil)
	}
	return errors.New(deploymentUsage)
}

// deploymentBulk starts, stops or extends every desktop (or a group's) of the deployments that
// match. It returns how many requests went through and how many failed. Flags as on the command
// line; --summary (for 'schedule run') ends the output with "SUMMARY ok=N failed=M". All failed:
// an ExitError 1 (the reasons are printed already).
func (e *Env) deploymentBulk(action string, args []string) (ok, failed int, err error) {
	var yes, force, wait, summary bool
	var queries, groups []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-y" || a == "--yes":
			yes = true
		case a == "--force":
			if action != "stop" {
				return 0, 0, errors.New("--force only applies to stop")
			}
			force = true
		case a == "--wait":
			if action == "extend" {
				return 0, 0, errors.New("--wait only applies to start and stop")
			}
			wait = true
		case a == "--group":
			if i+1 >= len(args) {
				return 0, 0, errors.New("--group needs a name")
			}
			i++
			groups = append(groups, args[i])
		case a == "--summary":
			summary = true
		case strings.HasPrefix(a, "-"):
			return 0, 0, fmt.Errorf("Unknown flag: %s", sanitize.Clean(a))
		default:
			queries = append(queries, a)
		}
	}
	if len(queries) == 0 {
		return 0, 0, fmt.Errorf("Usage: isardvdi deployment %s <deployment>... [--group NAME]... [-y]", action)
	}
	deps, err := e.deploymentsMatching(queries)
	if err != nil {
		return 0, 0, err
	}

	// Per deployment: its desktops in the chosen groups, and the ones the action applies to.
	type depPlan struct {
		id, name string
		desktops []*jsonx.Object
		todo     []*jsonx.Object
	}
	inGroups := func(d *jsonx.Object) bool {
		if len(groups) == 0 {
			return true
		}
		for _, g := range groups {
			if jqHasText(d.Get("group_name"), g) {
				return true
			}
		}
		return false
	}
	applies := func(d *jsonx.Object) bool {
		s := d.Get("status")
		switch action {
		case "start":
			return s == "Stopped" || s == "Failed"
		case "stop":
			return s != "Stopped" && s != "Failed"
		}
		return s == "Started"
	}
	var plans []depPlan
	var plan strings.Builder
	total := 0
	for _, d := range deps {
		p := depPlan{id: d.Get("id").(string), name: sanitize.Cell(jsonx.String(d.Get("name")))}
		l, err := e.deploymentDesktops(p.id)
		if err != nil {
			return 0, 0, err
		}
		if p.desktops, err = asObjects(l, "desktops"); err != nil {
			return 0, 0, err
		}
		var selected []*jsonx.Object
		for _, x := range p.desktops {
			if inGroups(x) {
				selected = append(selected, x)
				if applies(x) {
					p.todo = append(p.todo, x)
				}
			}
		}
		total += len(p.todo)
		fmt.Fprintf(&plan, "  %-32s %3d of %3d desktops", p.name, len(p.todo), len(selected))
		if len(groups) > 0 {
			var names []string
			for _, x := range selected {
				names = append(names, sanitize.Cell(jsonx.String(jsonx.Or(x.Get("group_name"), "?"))))
			}
			fmt.Fprintf(&plan, "   groups: %s", strings.Join(uniqSorted(names), ", "))
		}
		plan.WriteString("\n")
		plans = append(plans, p)
	}
	// A --group that picks nothing is most likely a typo: say which groups exist.
	for _, g := range groups {
		hit := false
		var names []string
		for _, p := range plans {
			for _, x := range p.desktops {
				if jqHasText(x.Get("group_name"), g) {
					hit = true
				}
				if gn := x.Get("group_name"); jsonx.Truthy(gn) {
					names = append(names, sanitize.Cell(jsonx.String(gn)))
				}
			}
		}
		if !hit {
			return 0, 0, fmt.Errorf("No desktop of these deployments is in a group matching \"%s\". Groups: %s",
				sanitize.Clean(g), strings.Join(uniqSorted(names), ", "))
		}
	}

	sum := func() {
		if summary {
			fmt.Fprintf(e.Out, "SUMMARY ok=%d failed=%d\n", ok, failed)
		}
	}
	if total == 0 {
		fmt.Fprintf(e.Out, "Nothing to do: no desktop to %s in:\n%s", action, plan.String())
		sum()
		return 0, 0, nil
	}
	verb := map[string]string{"start": "Start", "stop": "Stop", "extend": "Extend the auto-shutdown of"}[action]
	fmt.Fprintf(e.Err, "%s %d desktop(s):\n%s", verb, total, plan.String())
	if action != "extend" && !yes {
		sure, err := e.confirm("Go ahead?")
		if err != nil {
			return 0, 0, err
		}
		if !sure {
			return 0, 0, errors.New("Cancelled.")
		}
	}

	c, err := e.API()
	if err != nil {
		return 0, 0, err
	}
	var acted []*jsonx.Object // the desktops whose request went through
	for _, p := range plans {
		if len(p.todo) == 0 {
			continue
		}
		// The whole deployment in one request when no group narrows it down.
		if action != "extend" && len(groups) == 0 {
			var body []byte
			if action == "stop" {
				body = []byte(fmt.Sprintf(`{"force":%t}`, force))
			}
			if _, err := c.Call("PUT", "/api/v4/item/deployment/"+p.id+"/"+action, body); err != nil {
				failed += len(p.todo)
				e.Notef("%s: %v", p.name, err)
			} else {
				ok += len(p.todo)
				acted = append(acted, p.todo...)
			}
			continue
		}
		path := map[string]string{"start": "start", "stop": "stop", "extend": "extend-timeout"}[action]
		for _, x := range p.todo {
			id, _ := x.Get("id").(string)
			if !validate.UUID(id) {
				failed++
				e.Notef("Skipped an invalid desktop id: %s", sanitize.Clean(jsonx.String(x.Get("id"))))
				continue
			}
			who := sanitize.Cell(jsonx.String(jsonx.Or(x.Get("user_name"), jsonx.Or(x.Get("name"), "?"))))
			if _, err := c.Call("PUT", "/api/v4/item/desktop/"+id+"/"+path, nil); err != nil {
				failed++
				if code := api.ErrorCode(err); code != "" {
					e.Notef("  %s: %s", who, sanitize.Clean(code))
				} else {
					e.Notef("  %s: %v", who, err)
				}
				continue
			}
			ok++
			acted = append(acted, x)
			if force { // as 'stop --force': repeat the stop
				e.sleep(500 * time.Millisecond)
				c.Call("PUT", "/api/v4/item/desktop/"+id+"/stop", nil)
			}
		}
	}
	tail := "."
	if failed > 0 {
		tail = fmt.Sprintf(", %d failed.", failed)
	}
	switch action {
	case "start":
		fmt.Fprintf(e.Out, "Start requested for %d desktop(s)%s\n", ok, tail)
	case "stop":
		fmt.Fprintf(e.Out, "Stop requested for %d desktop(s)%s\n", ok, tail)
	default:
		fmt.Fprintf(e.Out, "Auto-shutdown extended for %d desktop(s)%s\n", ok, tail)
	}
	sum()
	if failed > 0 && ok == 0 {
		return ok, failed, &ExitError{Code: 1}
	}
	if wait && ok > 0 {
		ids := make([]string, len(plans))
		for i, p := range plans {
			ids[i] = p.id
		}
		return ok, failed, e.deploymentWait(action, acted, ids)
	} else if action != "extend" {
		fmt.Fprintln(e.Out, "Follow it with: isardvdi students <deployment>")
	}
	return ok, failed, nil
}

// uniqSorted is jq's unique: sorted, no repeats.
func uniqSorted(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// deploymentWait waits until each desktop acted on is Started (start) or Stopped (stop). Failed
// ends the wait for a desktop too, unless it was already Failed before (a start of a Failed
// desktop goes through Starting first). Temporary errors (no answer, 5xx) are waited out; a
// deployment whose list didn't come back counts as pending.
func (e *Env) deploymentWait(action string, acted []*jsonx.Object, deps []string) error {
	timeout, err := e.startTimeout()
	if err != nil {
		return err
	}
	init := map[string]any{}
	for _, x := range acted {
		init[jsonx.String(x.Get("id"))] = x.Get("status")
	}
	want := "Stopped"
	if action == "start" {
		want = "Started"
	}
	start := e.Now()
	shown := -10 * time.Second
	for {
		var states []*jsonx.Object
		for _, d := range deps {
			l, err := e.deploymentDesktops(d)
			var he *api.HTTPError
			if err != nil && !(errors.As(err, &he) && he.Temporary()) {
				return err
			}
			for _, it := range l {
				if m, ok := it.(*jsonx.Object); ok {
					if _, mine := init[jsonx.String(m.Get("id"))]; mine {
						states = append(states, m)
					}
				}
			}
		}
		done, failedNow := 0, 0
		for _, m := range states {
			s := m.Get("status")
			if s == "Failed" {
				failedNow++
			}
			if s == want || (s == "Failed" && init[jsonx.String(m.Get("id"))] != "Failed") {
				done++
			}
		}
		pending := len(init) - done
		if pending == 0 {
			fmt.Fprintf(e.Out, "All %s. Failed: %d.\n", want, failedNow)
			return nil
		}
		el := e.Now().Sub(start)
		if el >= timeout {
			return fmt.Errorf("Timed out after %d s: %d desktop(s) not %s yet.\nCheck with: isardvdi students <deployment> (or set ISARDVDI_START_TIMEOUT)",
				int(timeout.Seconds()), pending, want)
		}
		if el-shown >= 10*time.Second {
			shown = el
			fmt.Fprintf(e.Err, "  [%3ds/%ds] %d desktop(s) not %s yet\n", int(el.Seconds()), int(timeout.Seconds()), pending, want)
		}
		e.sleep(3 * time.Second)
	}
}

func init() {
	register(Spec{Name: "deployments", Aliases: []string{"deps"}, Order: HelpOrder("deployments"), Run: Deployments,
		Help: `deployments
    List the deployments you own or co-own.`})
	register(Spec{Name: "students", Order: HelpOrder("students"), Run: Students,
		Help: `students <deployment>
    List a deployment's desktops: student, group, state, IP, desktop id.`})
	register(Spec{Name: "deployment", Aliases: []string{"dep"}, Order: HelpOrder("deployment"), Run: Deployment,
		Help: `deployment start|stop|extend <deployment>... [--group NAME]... [-y] [--wait] [--force]
    Start, stop, or postpone the auto-shutdown of every desktop of the deployments (a
    whole class at once). Each <deployment> picks every deployment whose name contains it
    ("ASIX2" picks all of ASIX2's), and --group keeps only the students whose group
    contains NAME (repeatable). Lists what it will do and asks first (-y: don't ask).
    --wait: wait until all are Started / Stopped. --force (stop): stop at once, without a
    clean shutdown of the guest (with --group, as 'stop --force': the stop is sent twice).`})
}
