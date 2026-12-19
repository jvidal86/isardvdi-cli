package commands

// The timers behind 'schedule': systemd user units on Linux (as bash writes them), Task Scheduler
// tasks on Windows. Both are driven through e.run, so tests see the exact programs and arguments
// and never touch the real ones.

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/jvidal86/isardvdi-cli/internal/config"
	"github.com/jvidal86/isardvdi-cli/internal/jsonx"
)

type schedTimers interface {
	// need fails when this computer can't run timers; checked before a schedule is saved, so
	// none is left without its timer.
	need() error
	// sync writes (s != nil) or removes (s == nil) the timer of schedule name and (re)starts
	// it. quiet: no output (the rollback after a refusal).
	sync(name string, s *jsonx.Object, quiet bool) error
	// next is when the timer runs next, "" if unknown.
	next(name string, s *jsonx.Object) string
	// refused is the error after a refusal (the file was put back).
	refused() string
}

func (e *Env) schedTimers() schedTimers {
	if e.goos() == "windows" {
		return taskTimers{e}
	}
	return systemdTimers{e}
}

// schedCheck: a schedule's name and slots, checked again before they go into a timer (the file
// is private, but a timer line must never come from anything but what parseSlot writes).
func schedCheck(name string, s *jsonx.Object) error {
	if !schedNameRe.MatchString(name) {
		return fmt.Errorf("Bad schedule name in %s.", "schedules.json")
	}
	for _, slot := range sStrings(s, "slots") {
		if !schedSlotRe.MatchString(slot) {
			return fmt.Errorf("Bad slot \"%s\" in schedule %s.", strings.Map(func(r rune) rune {
				if r < 0x20 || r == 0x7f {
					return '?'
				}
				return r
			}, slot), name)
		}
	}
	if len(sStrings(s, "slots")) == 0 {
		return fmt.Errorf("Schedule %s has no class times.", name)
	}
	return nil
}

// schedExe is this program's absolute path, for the timer to run. Refused if the timer system
// can't take it as it is.
func (e *Env) schedExe() (string, error) {
	p, err := selfPath()
	if err != nil {
		return "", fmt.Errorf("Can't find this program's path: %v", err)
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	bad := func(r rune) bool { return r < 0x20 || r == 0x7f }
	if e.goos() == "windows" {
		// Quoted in the task, so spaces are fine; % would be expanded as a variable.
		abs := regexp.MustCompile(`^([A-Za-z]:\\|\\\\)`).MatchString(p)
		if !abs || strings.ContainsAny(p, `"%`) || strings.IndexFunc(p, bad) >= 0 {
			return "", fmt.Errorf("Can't use \"%s\" in a scheduled task: install isardvdi in a folder without %% or quotes.", cleanPath(p))
		}
		return p, nil
	}
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, " \t\n\v\f\r%\\\"'") || strings.IndexFunc(p, bad) >= 0 {
		return "", fmt.Errorf("Can't use \"%s\" in a systemd unit: install isardvdi in a path without spaces.", cleanPath(p))
	}
	return p, nil
}

func cleanPath(p string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, p)
}

// ---- Linux: systemd user units --------------------------------------------------------------

type systemdTimers struct{ e *Env }

// systemdUserDir is where user units live: $XDG_CONFIG_HOME/systemd/user, else ~/.config/...
func (e *Env) systemdUserDir() (string, error) {
	if x := e.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "systemd", "user"), nil
	}
	h, err := e.home()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".config", "systemd", "user"), nil
}

// ctl runs systemctl --user ARGS; nil writers discard.
func (t systemdTimers) ctl(stdout, stderr io.Writer, args ...string) error {
	p, err := t.e.lookPath("systemctl")
	if err != nil {
		return err
	}
	c := exec.Command(p, append([]string{"--user"}, args...)...)
	c.Stdout, c.Stderr = stdout, stderr
	return t.e.run(c)
}

func (t systemdTimers) need() error {
	if _, err := t.e.lookPath("systemctl"); err == nil && t.ctl(nil, nil, "show-environment") == nil {
		return nil
	}
	return errors.New(`Schedules need a running systemd user session (systemctl --user), which isn't
available here (WSL without systemd, or SSH without a desktop login?). Nothing was changed.`)
}

func (t systemdTimers) refused() string {
	return "systemd refused the timer (see above). Nothing was changed."
}

func (t systemdTimers) sync(name string, s *jsonx.Object, quiet bool) error {
	dir, err := t.e.systemdUserDir()
	if err != nil {
		return err
	}
	unit := schedUnit(name)
	timer, service := filepath.Join(dir, unit+".timer"), filepath.Join(dir, unit+".service")
	var out, errw io.Writer = t.e.Out, t.e.Err
	if quiet {
		out, errw = nil, nil
	}
	if s == nil {
		t.ctl(nil, nil, "disable", "--now", unit+".timer")
		os.Remove(timer)
		os.Remove(service)
		t.ctl(nil, nil, "daemon-reload")
		return nil
	}
	if err := schedCheck(name, s); err != nil {
		return err
	}
	exe, err := t.e.schedExe()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	svc := fmt.Sprintf("[Unit]\nDescription=IsardVDI: start the desktops of schedule %s\n\n[Service]\nType=oneshot\nExecStart=%s schedule run %s --from-timer\nTimeoutStartSec=15min\n", name, exe, name)
	var tm strings.Builder
	fmt.Fprintf(&tm, "[Unit]\nDescription=IsardVDI: start the desktops of schedule %s before class\n\n[Timer]\n", name)
	for _, slot := range sStrings(s, "slots") {
		cal := slotMinus(slot, sBefore(s))
		fmt.Fprintf(&tm, "OnCalendar=%s *-*-* %s:00\n", cal[:3], cal[4:])
	}
	// No Persistent=: a computer that was off at start time must not start the desktops of a
	// class that is long over when it comes back.
	tm.WriteString("AccuracySec=1s\n\n[Install]\nWantedBy=timers.target\n")
	if err := os.WriteFile(service, []byte(svc), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(timer, []byte(tm.String()), 0o644); err != nil {
		return err
	}
	if err := t.ctl(nil, errw, "daemon-reload"); err != nil {
		return errors.New("systemctl --user daemon-reload failed.")
	}
	if !sEnabled(s) {
		t.ctl(nil, nil, "disable", "--now", unit+".timer")
		return nil
	}
	if err := t.ctl(nil, errw, "enable", unit+".timer"); err != nil {
		return fmt.Errorf("Could not enable %s.timer.", unit)
	}
	if err := t.ctl(out, errw, "restart", unit+".timer"); err != nil {
		return fmt.Errorf("Could not start %s.timer.", unit)
	}
	return nil
}

func (t systemdTimers) next(name string, _ *jsonx.Object) string {
	var b bytes.Buffer
	if t.ctl(&b, nil, "show", "-p", "NextElapseUSecRealtime", "--value", schedUnit(name)+".timer") != nil {
		return ""
	}
	v := strings.TrimSpace(b.String())
	if v == "n/a" {
		return ""
	}
	return v
}

// ---- Windows: Task Scheduler ----------------------------------------------------------------

type taskTimers struct{ e *Env }

// taskName is the task of schedule name, in its own folder of the Task Scheduler Library.
func taskName(name string) string { return `\IsardVDI\` + schedUnit(name) }

func (t taskTimers) schtasks(stdout, stderr io.Writer, args ...string) error {
	p, err := t.e.lookPath("schtasks.exe")
	if err != nil {
		return err
	}
	c := exec.Command(p, args...)
	c.Stdout, c.Stderr = stdout, stderr
	return t.e.run(c)
}

func (t taskTimers) need() error {
	if _, err := t.e.lookPath("schtasks.exe"); err != nil {
		return errors.New("Schedules need the Windows Task Scheduler (schtasks.exe), which isn't available here. Nothing was changed.")
	}
	return nil
}

func (t taskTimers) refused() string {
	return "Task Scheduler refused the task (see above). Nothing was changed."
}

func (t taskTimers) sync(name string, s *jsonx.Object, quiet bool) error {
	var errw io.Writer = t.e.Err
	if quiet {
		errw = nil
	}
	if s == nil {
		t.schtasks(nil, nil, "/Delete", "/TN", taskName(name), "/F")
		return nil
	}
	if err := schedCheck(name, s); err != nil {
		return err
	}
	exe, err := t.e.schedExe()
	if err != nil {
		return err
	}
	domain, user := t.e.Getenv("USERDOMAIN"), t.e.Getenv("USERNAME")
	if sid := userSID(); sid != "" { // the SID: an AzureAD\Name may not map, a SID always does
		domain, user = "", sid
	}
	x := taskXML(name, s, exe, domain, user)
	f := filepath.Join(t.e.Dir, "task-"+name+".xml")
	if err := os.MkdirAll(t.e.Dir, 0o700); err != nil {
		return err
	}
	if err := config.WriteFile(f, utf16LE(x)); err != nil {
		return err
	}
	defer os.Remove(f)
	if err := t.schtasks(nil, errw, "/Create", "/XML", f, "/TN", taskName(name), "/F"); err != nil {
		return fmt.Errorf("Could not create the task %s.", taskName(name))
	}
	return nil
}

// next: computed from the slots (schtasks prints dates in the user's language and format), when
// the task exists.
func (t taskTimers) next(name string, s *jsonx.Object) string {
	if t.schtasks(nil, nil, "/Query", "/TN", taskName(name)) != nil {
		return ""
	}
	n := schedNextRun(s, t.e.Now())
	if n.IsZero() {
		return ""
	}
	return n.Format("Mon 2006-01-02 15:04:05 MST")
}

// schedNextRun: the next time (after now, in now's zone) one of s's timers fires.
func schedNextRun(s *jsonx.Object, now time.Time) time.Time {
	var best time.Time
	wd := (int(now.Weekday()) + 6) % 7
	for _, slot := range sStrings(s, "slots") {
		fire := slotMinus(slot, sBefore(s))
		m, ok := slotMinute(fire)
		if !ok {
			continue
		}
		day := (m/1440 - wd + 7) % 7
		c := time.Date(now.Year(), now.Month(), now.Day()+day, m%1440/60, m%60, 0, 0, now.Location())
		if !c.After(now) {
			c = c.AddDate(0, 0, 7)
		}
		if best.IsZero() || c.Before(best) {
			best = c
		}
	}
	return best
}

var taskDayNames = map[string]string{"Mon": "Monday", "Tue": "Tuesday", "Wed": "Wednesday",
	"Thu": "Thursday", "Fri": "Friday", "Sat": "Saturday", "Sun": "Sunday"}

func xmlText(s string) string {
	var b bytes.Buffer
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

// taskXML is the task of schedule s: one weekly trigger per class (minus "before"), in local
// time (no zone, so it follows summer time); no catch-up run after the computer was off
// (StartWhenAvailable false, like the missing Persistent= of the systemd timer); only while the
// user is logged on (InteractiveToken: no password stored); on battery too.
func taskXML(name string, s *jsonx.Object, exe, domain, user string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>` + xmlText("IsardVDI: start the desktops of schedule "+name+" before class") + `</Description>
  </RegistrationInfo>
  <Triggers>
`)
	for _, slot := range sStrings(s, "slots") {
		cal := slotMinus(slot, sBefore(s))
		// Any past date works as the start: the trigger repeats every week on its day.
		fmt.Fprintf(&b, `    <CalendarTrigger>
      <StartBoundary>2025-01-06T%s:00</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByWeek>
        <DaysOfWeek>
          <%s />
        </DaysOfWeek>
        <WeeksInterval>1</WeeksInterval>
      </ScheduleByWeek>
    </CalendarTrigger>
`, cal[4:], taskDayNames[cal[:3]])
	}
	b.WriteString(`  </Triggers>
  <Principals>
    <Principal id="Author">
`)
	if user != "" {
		id := user
		if domain != "" {
			id = domain + `\` + user
		}
		b.WriteString(`      <UserId>` + xmlText(cleanPath(id)) + "</UserId>\n")
	}
	enabled := "false"
	if sEnabled(s) {
		enabled = "true"
	}
	b.WriteString(`      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>` + enabled + `</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT15M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>` + xmlText(`"`+exe+`"`) + `</Command>
      <Arguments>` + xmlText("schedule run "+name+" --from-timer") + `</Arguments>
    </Exec>
  </Actions>
</Task>
`)
	return b.String()
}

// utf16LE: s as UTF-16 little-endian with a byte order mark, the encoding Task Scheduler itself
// exports tasks in (and that its XML declaration names).
func utf16LE(s string) []byte {
	u := utf16.Encode([]rune(strings.ReplaceAll(s, "\n", "\r\n")))
	b := make([]byte, 2+2*len(u))
	b[0], b[1] = 0xFF, 0xFE
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2+2*i:], c)
	}
	return b
}

// userSID is this user's SID on Windows (a seam for the tests).
var userSID = currentUserSID

// schedConfigDirCheck: a timer runs 'isardvdi schedule run' with none of this shell's variables, so
// it reads the default settings folder: scheduling from another one is refused before anything changes.
func (e *Env) schedConfigDirCheck() error {
	if d := e.Getenv("ISARDVDI_CONFIG_DIR"); d != "" {
		return fmt.Errorf("Scheduled runs use the default settings folder, but ISARDVDI_CONFIG_DIR points to %s:\n"+
			"the timer would not find this schedule. Unset ISARDVDI_CONFIG_DIR to schedule classes.", cleanPath(d))
	}
	return nil
}
