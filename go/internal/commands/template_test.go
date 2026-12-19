package commands

import (
	"strings"
	"testing"
)

const clsGroups = `[{"id":"g-1","name":"ASIX2 Mati"},{"id":"g-2","name":"ASIX1 Tarda"}]`

func templateAPI() *classAPI {
	f := newClassAPI()
	f.routes["GET /api/v4/items/desktops"] = `{"desktops":[{"id":"` + clsMine + `","name":"coolify","status":"Started"},` +
		`{"id":"` + clsS1 + `","name":"Windows base","status":"Stopped"}]}`
	f.routes["POST /api/v4/items/alloweds/term/groups"] = clsGroups
	f.routes["POST /api/v4/item/template"] = `{"id":"t-1"}`
	f.routes["GET /api/v4/items/templates"] = `{"templates":[{"id":"t-1","name":"Win\u001b[2J base","enabled":true,"status":"Stopped"},{"id":"t-2","name":"Old","enabled":false,"status":null}]}`
	return f
}

// == 5 groups: exact name or id only
func TestFindGroup(t *testing.T) {
	f := templateAPI()
	e, _, errb := classEnv(t, f, nil)
	if _, err := e.findGroup("ASIX"); err == nil || !strings.Contains(err.Error(), "No single group named exactly") ||
		!strings.Contains(err.Error(), "ASIX2 Mati\tg-1") {
		t.Errorf("prefix 'ASIX' refused, the groups listed: %v", err)
	}
	if id, err := e.findGroup("asix2 mati"); err != nil || id != "g-1" {
		t.Errorf("exact name -> its id: %q %v", id, err)
	}
	if id, err := e.findGroup("g-2"); err != nil || id != "g-2" {
		t.Errorf("exact id -> itself: %q %v", id, err)
	}
	if !strings.Contains(errb.String(), "Sharing with group: ASIX2 Mati (g-1)") {
		t.Errorf("says which group: %q", errb)
	}
	if !strings.Contains(f.writes(), `POST /api/v4/items/alloweds/term/groups {"table":"groups","term":"ASIX"}`) {
		t.Errorf("search: %q", f.writes())
	}
	f.set("POST /api/v4/items/alloweds/term/groups", `[{"id":"../x","name":"Evil"}]`)
	if _, err := e.findGroup("Evil"); err == nil || !strings.Contains(err.Error(), "invalid group id") {
		t.Errorf("unsafe group id refused: %v", err)
	}
	f.set("POST /api/v4/items/alloweds/term/groups", `{"error":"x"}`)
	if _, err := e.findGroup("Evil"); err == nil || !strings.Contains(err.Error(), "Unexpected answer to the group search") {
		t.Errorf("odd answer: %v", err)
	}
}

func TestTemplateList(t *testing.T) {
	e, out, _ := classEnv(t, templateAPI(), nil)
	for _, alias := range []string{"template", "templates"} {
		out.Reset()
		if err := Registry[alias](e, []string{"list"}); err != nil {
			t.Fatal(err)
		}
		l := strings.Split(strings.TrimSpace(out.String()), "\n")
		if len(l) != 3 || strings.Join(strings.Fields(l[0]), " ") != "NAME ENABLED STATUS ID" ||
			strings.Join(strings.Fields(l[1]), " ") != "Win?[2J base true Stopped t-1" ||
			strings.Join(strings.Fields(l[2]), " ") != "Old false null t-2" {
			t.Errorf("%s:\n%s", alias, out)
		}
	}
}

func TestTemplateCreate(t *testing.T) {
	f := templateAPI()
	e, out, _ := classEnv(t, f, nil)
	if err := Template(e, []string{"create", "windows", "Windows exam", "--group", "ASIX2 Mati", "--group", "g-2", "--disabled"}); err != nil {
		t.Fatal(err)
	}
	w := strings.Split(f.writes(), "\n")
	want := `POST /api/v4/item/template {"desktop_id":"` + clsS1 + `","name":"Windows exam","description":"","enabled":false,"allowed":{"users":false,"groups":["g-1","g-2"]}}`
	if len(w) != 3 || w[2] != want {
		t.Errorf("got\n%s\nwant last\n%s", f.writes(), want)
	}
	if out.String() != "Template \"Windows exam\" requested: t-1, shared with 2 group(s).\nThe server copies the disk now; check progress with: isardvdi template list\n" {
		t.Errorf("out %q", out)
	}

	f = templateAPI()
	f.routes["POST /api/v4/item/template"] = `{}`
	e, out, _ = classEnv(t, f, nil)
	if err := Template(e, []string{"create", clsS1, "Windows exam"}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(f.writes(), `"enabled":true,"allowed":{"users":false,"groups":false}}`) ||
		!strings.HasPrefix(out.String(), "Template \"Windows exam\" requested.\n") {
		t.Errorf("no group, no id: %q %q", f.writes(), out)
	}

	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"create", "coolify", "Windows exam"}, "Desktop must be Stopped (it is Started): isardvdi stop " + clsMine},
		{[]string{"create", clsS2, "Windows exam"}, "Desktop must be Stopped (it is unknown)"},
		{[]string{"create", "windows", "Windows exam", "--group", "ASIX"}, "No single group"}, // template group lookup stops on failure
		{[]string{"create", "windows", "Windows exam", "--group", "g-1", "--group", "nobody"}, "No single group"},
		{[]string{"create", "windows"}, "Usage: isardvdi template create"},
		{[]string{"create", "windows", "W!"}, "Invalid name"},
		{[]string{"create", "windows", "Windows exam", "--group"}, "--group needs a name or id"},
		{[]string{"create", "windows", "Windows exam", "x"}, "Too many arguments"},
		{[]string{"create", "nothing", "Windows exam"}, "No desktop matches"},
		{[]string{"frob"}, "Usage: isardvdi template list|create"},
	} {
		f := templateAPI()
		e, _, _ := classEnv(t, f, nil)
		err := Template(e, c.args)
		if err == nil || !strings.Contains(err.Error(), c.want) || f.count("POST /api/v4/item/template") != 0 {
			t.Errorf("%v: %v", c.args, err)
		}
	}
}
