package commands

// schedule: start deployments a few minutes before each class, from a timer on this computer
// (Linux: systemd user units; Windows: Task Scheduler, see schedule_timers.go). Kept in
// <config>/schedules.json as bash keeps it (the two versions read the same file on Linux):
// [{name, slots: ["Tue 15:00"...], before: MIN, deployments: [{id, name}], groups: [...],
// enabled}]. Each schedule's timer runs 'isardvdi schedule run NAME --from-timer'. Running twice
// (this computer and a laptop) is harmless: only Stopped/Failed desktops are started, and
// IsardVDI ignores a start of a desktop that is already starting or started.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jvidal86/isardvdi-cli/internal/api"
	"github.com/jvidal86/isardvdi-cli/internal/auth"
	"github.com/jvidal86/isardvdi-cli/internal/config"
	"github.com/jvidal86/isardvdi-cli/internal/jsonx"
	"github.com/jvidal86/isardvdi-cli/internal/match"
	"github.com/jvidal86/isardvdi-cli/internal/sanitize"
	"github.com/jvidal86/isardvdi-cli/internal/validate"
)

var (
	schedNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	// A saved slot, as parseSlot writes it. Checked again before it goes into a timer.
	schedSlotRe = regexp.MustCompile(`^(Mon|Tue|Wed|Thu|Fri|Sat|Sun) ([01][0-9]|2[0-3]):([0-5][0-9])$`)
	schedTimeRe = regexp.MustCompile(`^([01]?[0-9]|2[0-3]):([0-5][0-9])$`)
	schedDays   = []string{"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}
)

const schedUsage = `Usage: isardvdi schedule list [--json]
       isardvdi schedule add NAME --at "DAY HH:MM"... --deployment D... [--group G]... [--before MIN]
       isardvdi schedule edit NAME [--at ...]... [--deployment ...]... [--group ...]... [--no-group]
                                   [--before MIN] [--rename NEW]
       isardvdi schedule remove|enable|disable|run NAME
       isardvdi schedule test-push`

func (e *Env) schedFile() string    { return filepath.Join(e.Dir, "schedules.json") }
func (e *Env) schedLogFile() string { return filepath.Join(e.Dir, "schedule.log") }

func schedUnit(name string) string { return "isardvdi-schedule-" + name }

// ---- the file -------------------------------------------------------------------------------

// schedLoad reads every schedule (none when there is no file).
func (e *Env) schedLoad() ([]*jsonx.Object, error) {
	b, err := os.ReadFile(e.schedFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	v, err := jsonx.Parse(b)
	l, ok := v.([]any)
	if err != nil || !ok {
		return nil, fmt.Errorf("%s is not a list of schedules: fix or remove it.", e.schedFile())
	}
	all, err := asObjects(l, "schedules")
	if err != nil {
		return nil, fmt.Errorf("%s is not a list of schedules: fix or remove it.", e.schedFile())
	}
	return all, nil
}

// schedSave writes the schedules as `jq .` does, privately and atomically.
func (e *Env) schedSave(all []*jsonx.Object) error {
	l := make([]any, len(all))
	for i, s := range all {
		l[i] = s
	}
	b, err := jsonx.Pretty(l)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(e.Dir, 0o700); err != nil {
		return err
	}
	return config.WriteFile(e.schedFile(), b)
}

func schedFind(all []*jsonx.Object, name string) *jsonx.Object {
	for _, s := range all {
		if s.Get("name") == name {
			return s
		}
	}
	return nil
}

// Fields of a saved schedule (as jq reads them: a missing one is empty).
func sName(s *jsonx.Object) string  { v, _ := s.Get("name").(string); return v }
func sEnabled(s *jsonx.Object) bool { return s.Get("enabled") == true }

func sStrings(s *jsonx.Object, key string) []string {
	l, _ := s.Get(key).([]any)
	var out []string
	for _, v := range l {
		out = append(out, jsonx.String(v))
	}
	return out
}

func sBefore(s *jsonx.Object) int {
	v := int64(-1)
	switch n := s.Get("before").(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			v = i
		}
	case int:
		v = int64(n)
	}
	if v >= 0 && v <= 120 {
		return int(v)
	}
	return 2
}

type schedDep struct{ id, name string }

func sDeps(s *jsonx.Object) []schedDep {
	l, _ := s.Get("deployments").([]any)
	var out []schedDep
	for _, v := range l {
		if o, ok := v.(*jsonx.Object); ok {
			out = append(out, schedDep{jsonx.String(o.Get("id")), jsonx.String(o.Get("name"))})
		}
	}
	return out
}

func strList(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

// ---- times ----------------------------------------------------------------------------------

// dayNorm: a day name (English or Catalan, any case) as Mon..Sun; "" if unknown.
func dayNorm(d string) string {
	switch strings.ToLower(d) {
	case "mon", "monday", "dl", "dilluns":
		return "Mon"
	case "tue", "tuesday", "dt", "dimarts":
		return "Tue"
	case "wed", "wednesday", "dc", "dimecres":
		return "Wed"
	case "thu", "thursday", "dj", "dijous":
		return "Thu"
	case "fri", "friday", "dv", "divendres":
		return "Fri"
	case "sat", "saturday", "ds", "dissabte":
		return "Sat"
	case "sun", "sunday", "dg", "diumenge":
		return "Sun"
	}
	return ""
}

// parseSlot: "tue,thu 15:00" -> ["Tue 15:00", "Thu 15:00"].
func parseSlot(at string) ([]string, error) {
	f := strings.Fields(at)
	if len(f) != 2 {
		return nil, fmt.Errorf(`Bad --at "%s": use DAY HH:MM, e.g. "tue 15:00" or "mon,fri 18:30".`, sanitize.Clean(at))
	}
	m := schedTimeRe.FindStringSubmatch(f[1])
	if m == nil {
		return nil, fmt.Errorf(`Bad time "%s" in --at "%s": use HH:MM (24 h).`, sanitize.Clean(f[1]), sanitize.Clean(at))
	}
	h, _ := strconv.Atoi(m[1])
	hm := fmt.Sprintf("%02d:%s", h, m[2])
	var out []string
	for _, d := range strings.Fields(strings.ReplaceAll(f[0], ",", " ")) {
		n := dayNorm(d)
		if n == "" {
			return nil, fmt.Errorf(`Unknown day "%s" in --at "%s" (mon..sun, or dl dt dc dj dv ds dg).`, sanitize.Clean(d), sanitize.Clean(at))
		}
		out = append(out, n+" "+hm)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf(`Bad --at "%s": use DAY HH:MM, e.g. "tue 15:00" or "mon,fri 18:30".`, sanitize.Clean(at))
	}
	return out, nil
}

// slotMinute: a saved slot as minutes since Monday 00:00 (ok=false if it isn't one).
func slotMinute(slot string) (int, bool) {
	m := schedSlotRe.FindStringSubmatch(slot)
	if m == nil {
		return 0, false
	}
	i := 0
	for i = range schedDays {
		if schedDays[i] == m[1] {
			break
		}
	}
	h, _ := strconv.Atoi(m[2])
	mi, _ := strconv.Atoi(m[3])
	return i*1440 + h*60 + mi, true
}

// slotMinus: "Tue 15:00" minus min minutes -> "Tue 14:58" (crossing midnight moves to the day
// before; a week wraps around).
func slotMinus(slot string, min int) string {
	t, _ := slotMinute(slot)
	t = ((t-min)%10080 + 10080) % 10080
	return fmt.Sprintf("%s %02d:%02d", schedDays[t/1440], t%1440/60, t%60)
}

// weekMinute: a time as minutes since Monday 00:00, in its own (local) zone.
func weekMinute(t time.Time) int {
	return (int(t.Weekday())+6)%7*1440 + t.Hour()*60 + t.Minute()
}

// schedMinutesLate: minutes since the most recent start time (class time minus "before").
func schedMinutesLate(s *jsonx.Object, now time.Time) int {
	n, best := weekMinute(now), 99999
	for _, slot := range sStrings(s, "slots") {
		t, ok := slotMinute(slotMinus(slot, sBefore(s)))
		if !ok {
			continue
		}
		if d := ((n-t)%10080 + 10080) % 10080; d < best {
			best = d
		}
	}
	return best
}

// sortSlots: unique, in week order (jq's unique | sort_by(day index, text)).
func sortSlots(in []string) []string {
	out := uniqSorted(in)
	sort.SliceStable(out, func(i, j int) bool {
		a, _ := slotMinute(out[i])
		b, _ := slotMinute(out[j])
		return a/1440 < b/1440 || a/1440 == b/1440 && out[i] < out[j]
	})
	return out
}

// ---- the command ----------------------------------------------------------------------------

// Schedule: schedule list|add|edit|remove|enable|disable|run|test-push.
func Schedule(e *Env, args []string) error {
	sub := "list"
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "add", "edit", "enable", "disable":
		if err := e.schedConfigDirCheck(); err != nil {
			return err
		}
	}
	switch sub {
	case "list", "ls":
		return e.schedList(args)
	case "add":
		return e.schedAdd(args)
	case "edit":
		return e.schedEdit(args)
	case "remove", "rm", "delete":
		return e.schedRemove(args)
	case "enable", "disable":
		return e.schedEnable(sub, args)
	case "run":
		return e.schedRun(args)
	case "test-push":
		return e.schedTestPush(args)
	}
	return errors.New(schedUsage)
}

// schedOpts are the options shared by add and edit; nil fields were not given.
type schedOpts struct {
	slots, groups []any
	deps          []any
	before        *int
	rename        string
}

func (e *Env) schedParseOpts(args []string) (*schedOpts, error) {
	o := &schedOpts{}
	var slots, groups, deps []string
	noGroup := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		val := func(msg string) (string, error) {
			if i+1 >= len(args) {
				return "", errors.New(msg)
			}
			i++
			return args[i], nil
		}
		switch a {
		case "--at":
			v, err := val(`--at needs "DAY HH:MM"`)
			if err != nil {
				return nil, err
			}
			s, err := parseSlot(v)
			if err != nil {
				return nil, err
			}
			slots = append(slots, s...)
		case "--deployment":
			v, err := val("--deployment needs a deployment")
			if err != nil {
				return nil, err
			}
			deps = append(deps, v)
		case "--group":
			v, err := val("--group needs a name")
			if err != nil {
				return nil, err
			}
			groups = append(groups, v)
		case "--no-group":
			noGroup = true
		case "--before":
			v, err := val("--before needs minutes (0-120)")
			if err != nil {
				return nil, err
			}
			n, cerr := strconv.Atoi(v)
			if !regexp.MustCompile(`^[0-9]{1,3}$`).MatchString(v) || cerr != nil || n > 120 {
				return nil, errors.New("--before needs minutes (0-120)")
			}
			o.before = &n
		case "--rename":
			v, err := val("--rename needs a name")
			if err != nil {
				return nil, err
			}
			o.rename = v
		default:
			return nil, fmt.Errorf("Unknown option: %s", sanitize.Clean(a))
		}
	}
	if len(slots) > 0 {
		o.slots = strList(sortSlots(slots))
	}
	if len(deps) > 0 {
		l, err := e.deploymentList()
		if err != nil {
			return nil, err
		}
		picked := map[string]schedDep{}
		for _, q := range deps {
			id := q
			if !validate.UUID(q) {
				if id, err = match.ByName("deployment", l, q, "name", validate.UUID); err != nil {
					return nil, err
				}
			}
			name := id
			if d := byID(l, id); d != nil && d.Get("name") != nil {
				name = jsonx.String(d.Get("name"))
			}
			picked[id] = schedDep{id, name}
		}
		// jq's unique_by(.id): sorted by id.
		ids := make([]string, 0, len(picked))
		for id := range picked {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			d := jsonx.NewObject()
			d.Put("id", id)
			d.Put("name", picked[id].name)
			o.deps = append(o.deps, d)
		}
	}
	if noGroup {
		o.groups = []any{}
	}
	if len(groups) > 0 {
		o.groups = nil
		for _, g := range groups {
			if g != "" {
				o.groups = append(o.groups, g)
			}
		}
		if o.groups == nil {
			o.groups = []any{}
		}
	}
	return o, nil
}

func (e *Env) schedAdd(args []string) error {
	tm := e.schedTimers()
	if err := tm.need(); err != nil {
		return err
	}
	if len(args) < 1 || strings.HasPrefix(args[0], "-") {
		return errors.New(`Usage: isardvdi schedule add NAME --at "DAY HH:MM"... --deployment D... [--group G]... [--before MIN]`)
	}
	name := args[0]
	if !schedNameRe.MatchString(name) {
		return fmt.Errorf(`Bad name "%s": lowercase letters, digits and -, up to 32 (e.g. aso, sgbd, bd).`, sanitize.Clean(name))
	}
	all, err := e.schedLoad()
	if err != nil {
		return err
	}
	if schedFind(all, name) != nil {
		return fmt.Errorf(`There is already a schedule "%s". Change it with: isardvdi schedule edit %s`, name, name)
	}
	o, err := e.schedParseOpts(args[1:])
	if err != nil {
		return err
	}
	if o.rename != "" {
		return errors.New("--rename only applies to edit")
	}
	if o.slots == nil {
		return errors.New(`Give at least one --at "DAY HH:MM" (the time the class starts).`)
	}
	if o.deps == nil {
		return errors.New("Give at least one --deployment.")
	}
	s := jsonx.NewObject()
	s.Put("name", name)
	s.Put("slots", o.slots)
	before := 2
	if o.before != nil {
		before = *o.before
	}
	s.Put("before", before)
	s.Put("deployments", o.deps)
	if o.groups == nil {
		o.groups = []any{}
	}
	s.Put("groups", o.groups)
	s.Put("enabled", true)
	if err := e.schedCommit(tm, append(all, s), name); err != nil {
		return err
	}
	return e.schedList([]string{name})
}

func (e *Env) schedEdit(args []string) error {
	tm := e.schedTimers()
	if err := tm.need(); err != nil {
		return err
	}
	if len(args) < 1 || strings.HasPrefix(args[0], "-") {
		return errors.New("Usage: isardvdi schedule edit NAME [--at ...]... [--deployment ...]... [--group ...]... [--no-group] [--before MIN] [--rename NEW]")
	}
	name := args[0]
	all, err := e.schedLoad()
	if err != nil {
		return err
	}
	s := schedFind(all, name)
	if s == nil {
		return fmt.Errorf(`No schedule "%s". See: isardvdi schedule list`, sanitize.Clean(name))
	}
	if len(args) == 1 {
		return errors.New("Nothing to change. Options: --at, --deployment, --group, --no-group, --before, --rename")
	}
	o, err := e.schedParseOpts(args[1:])
	if err != nil {
		return err
	}
	newName := name
	if o.rename != "" {
		newName = o.rename
		if !schedNameRe.MatchString(newName) {
			return fmt.Errorf(`Bad name "%s": lowercase letters, digits and -, up to 32.`, sanitize.Clean(newName))
		}
		if newName != name && schedFind(all, newName) != nil {
			return fmt.Errorf(`There is already a schedule "%s".`, newName)
		}
	}
	s.Put("name", newName)
	if o.slots != nil {
		s.Put("slots", o.slots)
	}
	if o.deps != nil {
		s.Put("deployments", o.deps)
	}
	if o.groups != nil {
		s.Put("groups", o.groups)
	}
	if o.before != nil {
		s.Put("before", *o.before)
	}
	names := []string{name}
	if newName != name {
		names = append(names, newName) // the old name's timer goes, the new name's comes
	}
	if err := e.schedCommit(tm, all, names...); err != nil {
		return err
	}
	return e.schedList([]string{newName})
}

func (e *Env) schedRemove(args []string) error {
	if len(args) != 1 {
		return errors.New("Usage: isardvdi schedule remove NAME")
	}
	all, err := e.schedLoad()
	if err != nil {
		return err
	}
	if schedFind(all, args[0]) == nil {
		return fmt.Errorf(`No schedule "%s". See: isardvdi schedule list`, sanitize.Clean(args[0]))
	}
	var keep []*jsonx.Object
	for _, s := range all {
		if s.Get("name") != args[0] {
			keep = append(keep, s)
		}
	}
	if err := e.schedCommit(e.schedTimers(), keep, args[0]); err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "Removed schedule \"%s\" (its desktops are not touched).\n", args[0])
	return nil
}

func (e *Env) schedEnable(action string, args []string) error {
	tm := e.schedTimers()
	if err := tm.need(); err != nil {
		return err
	}
	if len(args) != 1 {
		return fmt.Errorf("Usage: isardvdi schedule %s NAME", action)
	}
	all, err := e.schedLoad()
	if err != nil {
		return err
	}
	s := schedFind(all, args[0])
	if s == nil {
		return fmt.Errorf(`No schedule "%s". See: isardvdi schedule list`, sanitize.Clean(args[0]))
	}
	s.Put("enabled", action == "enable")
	if err := e.schedCommit(tm, all, args[0]); err != nil {
		return err
	}
	if action == "enable" {
		fmt.Fprintf(e.Out, "Schedule \"%s\" is on.\n", args[0])
	} else {
		fmt.Fprintf(e.Out, "Schedule \"%s\" is off (holidays?): isardvdi schedule enable %s\n", args[0], args[0])
	}
	return nil
}

// schedCommit saves all as the schedules and brings the timers of names in line. If the timer
// system refuses, the previous file comes back (byte for byte) and the timers follow it again, so
// the file never lists a schedule without its timer.
func (e *Env) schedCommit(tm schedTimers, all []*jsonx.Object, names ...string) error {
	old, readErr := os.ReadFile(e.schedFile())
	had := readErr == nil
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return readErr
	}
	if err := e.schedSave(all); err != nil {
		return err
	}
	// The rollback (quiet) goes through every name even when one fails again, so a new name's
	// timer is removed whatever happens to the old one's (bash stops at the first failure).
	syncAll := func(quiet bool) error {
		for _, n := range names {
			if err := tm.sync(n, schedFind(all, n), quiet); err != nil && !quiet {
				return err
			}
		}
		return nil
	}
	if err := syncAll(false); err != nil {
		e.Notef("%v", err)
		if had {
			config.WriteFile(e.schedFile(), old)
		} else {
			os.Remove(e.schedFile())
		}
		all, _ = e.schedLoad()
		syncAll(true)
		return errors.New(tm.refused())
	}
	return nil
}

// schedLast: the last log line of schedule name, without its "[name]" ("" if none).
func (e *Env) schedLast(name string) string {
	b, _ := os.ReadFile(e.schedLogFile())
	last := ""
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, " ["+name+"] ") {
			last = l
		}
	}
	return strings.Replace(last, " ["+name+"]", "", 1)
}

func (e *Env) schedList(args []string) error {
	if len(args) > 0 && args[0] == "--json" {
		return e.schedListJSON()
	}
	all, err := e.schedLoad()
	if err != nil {
		return err
	}
	var show []*jsonx.Object
	if len(args) > 0 {
		s := schedFind(all, args[0])
		if s == nil {
			return fmt.Errorf(`No schedule "%s". See: isardvdi schedule list`, sanitize.Clean(args[0]))
		}
		show = []*jsonx.Object{s}
	} else {
		show = all
	}
	if len(show) == 0 {
		fmt.Fprintln(e.Out, "No schedules. Add one, e.g.:")
		fmt.Fprintln(e.Out, `  isardvdi schedule add aso --at "tue 15:00" --at "thu 16:00" --deployment "win server 25"`)
		return nil
	}
	// Current names and sizes of the deployments, if the server answers (else the saved names).
	quiet := *e
	quiet.Err = io.Discard
	cur, err := quiet.deploymentList()
	if err != nil {
		cur = nil
	}
	tm := e.schedTimers()
	var b strings.Builder
	for _, s := range show {
		n := sName(s)
		off := ""
		if !sEnabled(s) {
			off = "   (OFF)"
		}
		fmt.Fprintf(&b, "%s%s\n", sanitize.Cell(n), off)
		fmt.Fprintf(&b, "  class:   %s  →  desktops start %d min before\n", sanitize.Cell(strings.Join(sStrings(s, "slots"), ", ")), sBefore(s))
		for _, d := range sDeps(s) {
			if c := byID(cur, d.id); c != nil {
				name := d.name
				if v := c.Get("name"); jsonx.Truthy(v) {
					name = jsonx.String(v)
				}
				fmt.Fprintf(&b, "  starts:  %s  (%s desktops)\n", sanitize.Cell(name), sanitize.Cell(jsonx.String(c.Get("total_desktops"))))
			} else {
				fmt.Fprintf(&b, "  starts:  %s  (not found on the server)\n", sanitize.Cell(d.name))
			}
		}
		if g := sStrings(s, "groups"); len(g) > 0 {
			fmt.Fprintf(&b, "  groups:  %s only\n", sanitize.Cell(strings.Join(g, ", ")))
		}
		next := "-"
		if nx := tm.next(n, s); sEnabled(s) && nx != "" {
			next = nx
		}
		fmt.Fprintf(&b, "  next:    %s\n", sanitize.Cell(next))
		if last := e.schedLast(n); last != "" {
			fmt.Fprintf(&b, "  last:    %s\n", sanitize.Cell(last))
		}
		b.WriteString("\n")
	}
	_, err = io.WriteString(e.Out, b.String())
	return err
}

// schedListJSON is for programs (the tray): every schedule as saved, plus its timer's next run and
// its last result. Works without the server. Same format as bash's (jq .).
func (e *Env) schedListJSON() error {
	all, err := e.schedLoad()
	if err != nil {
		return err
	}
	tm := e.schedTimers()
	out := []any{}
	for _, s := range all {
		n := sName(s)
		if n == "" {
			continue
		}
		o := jsonx.NewObject()
		for _, k := range s.Keys() {
			o.Put(k, s.Get(k))
		}
		next := ""
		if sEnabled(s) {
			next = tm.next(n, s)
		}
		o.Put("next", next)
		o.Put("last", sanitize.Cell(e.schedLast(n)))
		out = append(out, o)
	}
	b, err := jsonx.Pretty(out)
	if err != nil {
		return err
	}
	_, err = e.Out.Write(b)
	return err
}

// ---- run: what the timer runs ---------------------------------------------------------------

func (e *Env) schedRun(args []string) error {
	name, fromTimer := "", false
	for _, a := range args {
		switch {
		case a == "--from-timer":
			fromTimer = true
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("Unknown flag: %s", sanitize.Clean(a))
		case name != "":
			return errors.New("Usage: isardvdi schedule run NAME")
		default:
			name = a
		}
	}
	if name == "" {
		return errors.New("Usage: isardvdi schedule run NAME")
	}
	all, err := e.schedLoad()
	if err != nil {
		return err
	}
	s := schedFind(all, name)
	if s == nil {
		return fmt.Errorf(`No schedule "%s".`, sanitize.Clean(name))
	}
	// Never fall back to a Microsoft sign-in from a timer: it would log the web browser out.
	if !e.Store().Exists(auth.APIKeyName) {
		const msg = "Schedules need an API key (isardvdi apikey create --from-browser)."
		if fromTimer {
			// Nobody reads a timer's output (Windows doesn't even keep it): log it and say it.
			e.schedLog(name, "FAILED: no API key")
			e.schedNotify(name, "FAILED to start the desktops. "+msg, "critical")
			e.ntfyPush("IsardVDI: "+name, "FAILED to start the desktops. "+msg, "high")
		}
		return errors.New(msg)
	}
	if !sEnabled(s) {
		return e.schedLog(name, "skipped: the schedule is off")
	}
	if fromTimer {
		if late := schedMinutesLate(s, e.Now()); late > 15 {
			return e.schedLog(name, fmt.Sprintf("skipped: %d min after start time (computer asleep or off?)", late))
		}
	}
	var out string
	var failed int
	var missing []string
	var runErr error
	for attempt := 1; attempt <= 4; attempt++ {
		out, failed, missing, runErr = e.schedAttempt(s)
		// Shown as bash shows it (it has no SUMMARY line to hide: the counts come back as values).
		io.WriteString(e.Out, out)
		if runErr == nil || !fromTimer || attempt == 4 {
			break
		}
		e.sleep(30 * time.Second)
	}
	miss := ""
	if len(missing) > 0 {
		miss = " Not on the server any more: " + strings.Join(missing, ", ") + "."
	}
	if runErr == nil {
		// The wording is for the log; the decision comes from the counts.
		msg := ""
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, "Start requested") || strings.HasPrefix(l, "Nothing to do") {
				msg = l
				break
			}
		}
		if strings.HasPrefix(msg, "Nothing to do") {
			msg = "nothing to do: all already running"
		}
		if msg == "" {
			msg = "done"
		}
		if failed > 0 || miss != "" {
			e.schedLog(name, "PARTIAL: "+msg+miss)
			e.schedNotify(name, "Some desktops did not start. See: isardvdi schedule list", "critical")
			e.ntfyPush("IsardVDI: "+name, "Some desktops did not start. See: isardvdi schedule list", "high")
		} else {
			e.schedLog(name, "ok: "+msg)
			e.schedNotify(name, msg, "normal")
		}
		return nil
	}
	// The log keeps the cause (server text, cleaned); the notification only text of ours.
	e.schedLog(name, "FAILED: "+schedCause(out))
	e.schedNotify(name, "FAILED to start the desktops. "+schedHint(out), "critical")
	e.ntfyPush("IsardVDI: "+name, "FAILED to start the desktops. "+schedHint(out), "high")
	return &ExitError{Code: 1}
}

// schedAttempt is one try at starting schedule s's desktops. out is everything it printed (its
// error included), as bash's $(... 2>&1) has it.
func (e *Env) schedAttempt(s *jsonx.Object) (out string, failed int, missing []string, err error) {
	var buf bytes.Buffer
	sub := *e
	sub.Out, sub.Err = &buf, &buf
	defer func() {
		if err != nil {
			var xe *ExitError
			if !errors.As(err, &xe) || xe.Msg != "" {
				fmt.Fprintln(&buf, err)
			}
		}
		out = buf.String()
	}()
	l, err := sub.deploymentList()
	if err != nil {
		return "", 0, nil, err
	}
	// A deployment deleted on the server is left out; the others still start.
	var ids []string
	for _, d := range sDeps(s) {
		if byID(l, d.id) != nil && validate.UUID(d.id) {
			ids = append(ids, d.id)
		} else {
			missing = append(missing, sanitize.Cell(d.name))
		}
	}
	if len(ids) == 0 {
		return "", 0, missing, errors.New("None of its deployments exists on the server any more.")
	}
	a := append([]string{}, ids...)
	for _, g := range sStrings(s, "groups") {
		a = append(a, "--group", g)
	}
	a = append(a, "-y")
	_, failed, err = sub.deploymentBulk("start", a)
	return "", failed, missing, err
}

// schedCause: the one line a failed run's log entry keeps: the first line of a known message of
// ours (the rest says what to do), else the last line (where the error ends up).
func schedCause(out string) string {
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	for _, known := range []string{api.MaintenanceMsg, api.APIKeyRevokedMsg, "The API key is in the system keyring, which can't be read now"} {
		for _, l := range lines {
			if strings.Contains(l, known) {
				return l
			}
		}
	}
	return lines[len(lines)-1]
}

// schedHint: what a failure notification says to do: only text of ours (notifications can render
// markup, and the push goes to a phone).
func schedHint(out string) string {
	switch {
	case strings.Contains(out, api.MaintenanceMsg):
		return "The IsardVDI portal is under maintenance: start them when it ends (isardvdi schedule run NAME)."
	case strings.Contains(out, api.APIKeyRevokedMsg):
		return "The portal no longer accepts the API key (a newer one was made). Copy it from the device that has it: isardvdi apikey pull, or isardvdi apikey create --from-browser here."
	// Go's own message is "API key expired on <date>"; bash's "The API key has expired".
	case strings.Contains(out, "API key rejected"), strings.Contains(out, "API key has expired"), strings.Contains(out, "API key expired"):
		return "The API key no longer works: isardvdi apikey create --from-browser"
	case strings.Contains(out, "keyring, which can't be read now"):
		return "The keyring holding the API key is locked: unlock it (KeePassXC)."
	case strings.Contains(out, "network error"), strings.Contains(out, "HTTP 000"):
		return "No connection to the portal."
	}
	return "See: isardvdi schedule list"
}

// schedLog adds a line to the schedule log, keeping the last 200.
func (e *Env) schedLog(name, text string) error {
	text = strings.ReplaceAll(sanitize.Clean(text), "\n", " ")
	line := e.Now().Format("Mon 2006-01-02 15:04") + " [" + name + "] " + text
	b, _ := os.ReadFile(e.schedLogFile())
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(b) == 0 {
		lines = nil
	}
	if len(lines) > 199 {
		lines = lines[len(lines)-199:]
	}
	lines = append(lines, line)
	if err := os.MkdirAll(e.Dir, 0o700); err != nil {
		return err
	}
	return config.WriteFile(e.schedLogFile(), []byte(strings.Join(lines, "\n")+"\n"))
}

func init() {
	register(Spec{Name: "schedule", Aliases: []string{"schedules", "sched"}, Order: HelpOrder("schedule"), Run: Schedule,
		Help: `schedule [list] [--json]
    Your class schedules: when, what they start, next and last run. --json: the same for
    programs (the tray).
schedule add NAME --at "DAY HH:MM"... --deployment D... [--group G]... [--before MIN]
    Start the deployments' desktops MIN minutes (default 2) before each class, by a timer
    on this computer (Linux: a systemd user timer; Windows: a Task Scheduler task in
    \IsardVDI). The computer must be on, with you logged in. DAY: mon..sun or dl dt dc dj
    dv ds dg, several as "tue,thu 15:00". Needs an API key. Only Stopped or Failed
    desktops are started, so running it from two computers is harmless. A start more than
    15 min late (computer asleep) is skipped; a failed one is retried for ~2 min.
    Results: notification + 'schedule list'.
schedule edit NAME [--at ...]... [--deployment ...]... [--group ...]... [--no-group]
              [--before MIN] [--rename NEW]
    Change a schedule; a repeated option replaces them all.
schedule enable|disable NAME
    Switch a schedule on or off (holidays) without losing it.
schedule remove NAME
    Delete a schedule and its timer.
schedule run NAME
    Start its desktops now (what the timer runs).
schedule test-push
    Send a test push to your phone. A failed (or partial) class start is pushed through
    ntfy when ntfy.conf in the settings folder has NTFY_URL=https://ntfy.sh/<secret topic>.`})
}
