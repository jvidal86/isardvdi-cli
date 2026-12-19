package commands

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jvidal86/isardvdi-cli/internal/jsonx"
	"github.com/jvidal86/isardvdi-cli/internal/match"
	"github.com/jvidal86/isardvdi-cli/internal/sanitize"
	"github.com/jvidal86/isardvdi-cli/internal/validate"
)

// findOwnDesktop: a UUID as it is, else the one of your desktops whose name contains query
// (bash's find_desktop: no bastion-id alias, no students).
func (e *Env) findOwnDesktop(query string) (string, error) {
	if validate.UUID(query) {
		return query, nil
	}
	own, err := e.desktops()
	if err != nil {
		return "", err
	}
	return match.ByName("desktop", own, query, "name", validate.UUID)
}

// findGroup uses the group search of the web UI's sharing picker (it works for non-admin
// roles). Exact name or id only: a prefix like "ASIX" must not quietly share with "ASIX2 Mati".
func (e *Env) findGroup(query string) (string, error) {
	c, err := e.API()
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(map[string]string{"table": "groups", "term": query})
	if err != nil {
		return "", err
	}
	resp, err := c.Call("POST", "/api/v4/items/alloweds/term/groups", body)
	if err != nil {
		return "", err
	}
	v, _ := jsonx.Parse(resp)
	l, ok := v.([]any)
	if !ok {
		return "", errors.New("Unexpected answer to the group search.")
	}
	found, err := asObjects(l, "groups")
	if err != nil {
		return "", errors.New("Unexpected answer to the group search.")
	}
	var exact []any
	for _, g := range found {
		if g.Get("id") == query || jqLower(g.Get("name")) == jqLower(query) {
			exact = append(exact, g)
		}
	}
	if len(exact) != 1 {
		var b strings.Builder
		fmt.Fprintf(&b, "No single group named exactly \"%s\". Groups found:\n", sanitize.Clean(query))
		for _, g := range found {
			fmt.Fprintf(&b, "%s\t%s\n", sanitize.Cell(jsonx.String(g.Get("name"))), sanitize.Cell(jsonx.String(g.Get("id"))))
		}
		b.WriteString("Use the exact name or the id.")
		return "", errors.New(b.String())
	}
	id, err := match.ByName("group", exact, query, "name", validate.ID)
	if err != nil {
		return "", err
	}
	e.Notef("Sharing with group: %s (%s)", sanitize.Cell(jsonx.String(exact[0].(*jsonx.Object).Get("name"))), id)
	return id, nil
}

// Template: template list | create.
func Template(e *Env, args []string) error {
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "list", "ls":
		l, err := e.list("/api/v4/items/templates", "templates", "templates")
		if err != nil {
			return err
		}
		ts, err := asObjects(l, "templates")
		if err != nil {
			return err
		}
		rows := [][]string{{"NAME", "ENABLED", "STATUS", "ID"}}
		for _, t := range ts {
			rows = append(rows, []string{jsonx.String(t.Get("name")), jsonx.String(t.Get("enabled")),
				jsonx.String(t.Get("status")), jsonx.String(t.Get("id"))})
		}
		return printColumns(e.Out, rows)
	case "create":
		return e.templateCreate(args)
	}
	return errors.New("Usage: isardvdi template list|create (see: isardvdi help)")
}

// templateCreate makes a template from a stopped desktop. It copies the desktop's disk as it
// is now, so for an install exercise make it from a desktop that was never installed into.
func (e *Env) templateCreate(args []string) error {
	desktop, name, enabled := "", "", true
	var groups []string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--group":
			if i+1 >= len(args) {
				return errors.New("--group needs a name or id")
			}
			i++
			groups = append(groups, args[i])
		case a == "--disabled":
			enabled = false
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("Unknown flag: %s", sanitize.Clean(a))
		case desktop == "":
			desktop = a
		case name == "":
			name = a
		default:
			return errors.New("Too many arguments")
		}
	}
	if name == "" {
		return errors.New("Usage: isardvdi template create <desktop> <template-name> [--group G]... [--disabled]")
	}
	if err := checkName(name); err != nil {
		return err
	}
	id, err := e.findOwnDesktop(desktop)
	if err != nil {
		return err
	}
	own, err := e.desktops()
	if err != nil {
		return err
	}
	if st := state(byID(own, id)); st != "Stopped" {
		return fmt.Errorf("Desktop must be Stopped (it is %s): isardvdi stop %s", st, id)
	}
	// Every group is found before anything is created.
	var gids []any
	for _, g := range groups {
		gid, err := e.findGroup(g)
		if err != nil {
			return err
		}
		gids = append(gids, gid)
	}
	allowed := jsonx.NewObject()
	allowed.Put("users", false)
	if len(gids) == 0 {
		allowed.Put("groups", false)
	} else {
		allowed.Put("groups", gids)
	}
	req := jsonx.NewObject()
	req.Put("desktop_id", id)
	req.Put("name", name)
	req.Put("description", "")
	req.Put("enabled", enabled)
	req.Put("allowed", allowed)
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	c, err := e.API()
	if err != nil {
		return err
	}
	resp, err := c.Call("POST", "/api/v4/item/template", body)
	if err != nil {
		return err
	}
	msg := fmt.Sprintf("Template \"%s\" requested", name)
	if tid := answerID(resp); tid != "" {
		msg += ": " + tid
	}
	if len(gids) > 0 {
		msg += fmt.Sprintf(", shared with %d group(s)", len(gids))
	}
	fmt.Fprintln(e.Out, msg+".")
	fmt.Fprintln(e.Out, "The server copies the disk now; check progress with: isardvdi template list")
	return nil
}

func init() {
	register(Spec{Name: "template", Aliases: []string{"templates"}, Order: HelpOrder("template"), Run: Template,
		Help: `template list
    Your templates (name, enabled, status, id).
template create <desktop> <template-name> [--group NAME|ID]... [--disabled]
    Make a template from a stopped desktop and share it with each --group (repeatable).
    The disk is copied as it is.`})
}
