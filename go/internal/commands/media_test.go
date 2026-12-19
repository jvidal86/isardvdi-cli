package commands

import (
	"strings"
	"testing"
	"time"
)

const (
	clsU1 = "11111111-1111-1111-1111-111111111111"
	clsU2 = "22222222-2222-2222-2222-222222222222"
)

func mediaAPI(mine, shared string) *classAPI {
	f := newClassAPI()
	f.routes["GET /api/v4/items/media"] = mine
	f.routes["GET /api/v4/items/media/get-shared"] = shared
	return f
}

// == 2 waitMedia
func TestWaitMedia(t *testing.T) {
	f := mediaAPI(`HTTP 403 {"error":"no"}`, `{}`)
	e, _, _ := classEnv(t, f, nil)
	if err := e.waitMedia(clsU1, time.Minute); err == nil || f.count("GET /api/v4/items/media") != 1 {
		t.Errorf("a hard error (401, failed sign-in) stops at once: %v, %d calls", err, f.count("GET /api/v4/items/media"))
	}

	n := 0
	f = mediaAPI(``, `{}`)
	f.hook = func(m, p, b string) (string, bool) {
		if p == "/api/v4/items/media" {
			n++
			if n <= 2 {
				return "HTTP 503 busy", true
			}
			return `{"media":[{"id":"` + clsU1 + `","status":"Downloaded"}]}`, true
		}
		return "", false
	}
	e, _, _ = classEnv(t, f, nil)
	if err := e.waitMedia(clsU1, time.Minute); err != nil || n != 3 {
		t.Errorf("temporary errors retried, then Downloaded: %v after %d", err, n)
	}

	f = mediaAPI(`{"media":[{"id":"`+clsU1+`","status":"Down\u001b]52;c;QQ==\u0007loading","progress":{"received_percent":"\u001b[2J"}}]}`, `{}`)
	e, _, errb := classEnv(t, f, nil)
	err := e.waitMedia(clsU1, 6*time.Second)
	if err == nil || !strings.Contains(err.Error(), "Timed out after 6 s") || strings.ContainsAny(errb.String(), "\x1b\x07") ||
		!strings.Contains(errb.String(), "state=Down]52;c;QQ==loading 0%") {
		t.Errorf("state and percent printed clean: %v %q", err, errb)
	}

	// The deadline counts the time the requests take, too (bash: real seconds).
	var slowEnv *Env
	f = mediaAPI(``, `{}`)
	calls := 0
	f.hook = func(m, p, b string) (string, bool) {
		if p == "/api/v4/items/media" {
			calls++
			slowEnv.sleep(2 * time.Second) // a slow answer
			return "HTTP 504 slow", true
		}
		return "", false
	}
	e, _, _ = classEnv(t, f, nil)
	slowEnv = e
	if err := e.waitMedia(clsU1, 4*time.Second); err == nil || calls != 1 {
		t.Errorf("deadline in the clock's seconds: %v, %d calls", err, calls)
	}

	f = mediaAPI(`{"media":[{"id":"`+clsU1+`","status":"DownloadFailed"}]}`, `{}`)
	e, _, _ = classEnv(t, f, nil)
	if err := e.waitMedia(clsU1, time.Minute); err == nil || !strings.Contains(err.Error(), "ended in state DownloadFailed") {
		t.Errorf("failed: %v", err)
	}

	f = mediaAPI(`{"media":[{"id":"`+clsU1+`","status":"Downloading","progress":{"received_percent":42.7}}]}`, `{}`)
	e, _, errb = classEnv(t, f, nil)
	e.waitMedia(clsU1, 10*time.Second)
	if !strings.Contains(errb.String(), "  [   0s/10s] state=Downloading 42%") {
		t.Errorf("progress floored: %q", errb)
	}
}

// == 3 your own media win; == 4 the shared ones are optional
func TestMediaLookup(t *testing.T) {
	f := mediaAPI(`{"media":[{"id":"`+clsU2+`-x","name":null},{"id":"`+clsU1+`","name":"ubuntu-24.iso"}]}`,
		`{"media":[{"id":"`+clsU2+`","name":"ubuntu-24.iso"}]}`)
	e, _, errb := classEnv(t, f, nil)
	if id, err := e.findMedia("ubuntu-24"); err != nil || id != clsU1 {
		t.Errorf("own media chosen despite a null name: %q %v", id, err)
	}
	if id, err := e.findMedia(clsU2); err != nil || id != clsU2 || !strings.Contains(errb.String(), "Using media shared by another user: ubuntu-24.iso") {
		t.Errorf("a shared one by id, said so: %q %v %q", id, err, errb)
	}

	f = mediaAPI(`{"media":[{"id":"`+clsU1+`","name":"mine"}]}`, `HTTP 404 nope`)
	e, _, _ = classEnv(t, f, nil)
	if all, err := e.mediaAll(); err != nil || len(all) != 1 || all[0].Get("source") != "mine" {
		t.Errorf("get-shared failing -> own media still listed: %v %v", all, err)
	}
	f = mediaAPI(`{"media":[]}`, `<html>`)
	e, _, _ = classEnv(t, f, nil)
	if all, err := e.mediaAll(); err != nil || len(all) != 0 {
		t.Errorf("get-shared not JSON -> empty list, no crash: %v %v", all, err)
	}
	f = mediaAPI(`HTTP 500 down`, `{}`)
	e, _, _ = classEnv(t, f, nil)
	if _, err := e.mediaAll(); err == nil {
		t.Error("own media failing -> error (not an empty list)")
	}
	f = mediaAPI(`<html>`, `{}`)
	e, _, _ = classEnv(t, f, nil)
	if _, err := e.mediaAll(); err == nil {
		t.Error("own media not JSON -> error")
	}
}

func TestMediaListAndStatus(t *testing.T) {
	f := mediaAPI(`{"media":[{"id":"`+clsU1+`","name":"Win\u001b[2J11","kind":"iso","status":"Downloading","progress":{"received_percent":37}},`+
		`{"id":"m2","name":"floppy","kind":"floppy","status":"Downloaded"}]}`,
		`{"media":[{"id":"`+clsU2+`","name":"shared one","kind":"iso","status":"Downloaded"}]}`)
	e, out, _ := classEnv(t, f, nil)
	if err := Media(e, []string{"list"}); err != nil {
		t.Fatal(err)
	}
	l := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(l) != 4 || strings.Join(strings.Fields(l[0]), " ") != "NAME KIND STATUS SOURCE ID" ||
		!strings.Contains(l[1], "Downloading 37%") || !strings.Contains(l[1], "Win?[2J11") || !strings.Contains(l[3], "shared") ||
		strings.Contains(out.String(), "\x1b") {
		t.Errorf("list:\n%s", out)
	}
	out.Reset()
	if err := Media(e, []string{"status", "floppy"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"id": "m2"`) || !strings.Contains(out.String(), `"source": "mine"`) {
		t.Errorf("status: %q", out)
	}
	for _, c := range [][]string{{"status"}, {"frob"}, nil} {
		if err := Media(e, c); err == nil || !strings.Contains(err.Error(), "Usage: isardvdi media") {
			t.Errorf("%v: %v", c, err)
		}
	}
}

func TestMediaAdd(t *testing.T) {
	f := mediaAPI(`{"media":[{"id":"`+clsU1+`","name":"Ubuntu ISO","status":"Downloaded"}]}`, `{}`)
	f.routes["POST /api/v4/item/media"] = `{"id":"` + clsU1 + `"}`
	e, out, _ := classEnv(t, f, nil)
	if err := Media(e, []string{"add", "Ubuntu ISO", "https://example.org/u.iso"}); err != nil {
		t.Fatal(err)
	}
	want := `POST /api/v4/item/media {"name":"Ubuntu ISO","description":"","kind":"iso","url":"https://example.org/u.iso","hypervisors_pools":["default"],"allowed":{"users":false,"groups":false}}`
	if w := f.writes(); w != want {
		t.Errorf("got  %s\nwant %s", w, want)
	}
	if out.String() != "Media "+clsU1+" created; the server is downloading it.\nDownloaded: "+clsU1+"\n" {
		t.Errorf("out %q", out)
	}

	// No id in the answer: an exact name among your own media only.
	f = mediaAPI(`{"media":[{"id":"`+clsU1+`","name":"Ubuntu ISO"},{"id":"`+clsU2+`","name":"ubuntu iso"}]}`, `{"media":[{"id":"x","name":"Floppy A"}]}`)
	e, out, _ = classEnv(t, f, nil)
	if err := Media(e, []string{"add", "--no-wait", "Ubuntu ISO", "https://example.org/u.iso", "--kind", "floppy"}); err != nil {
		t.Fatal(err)
	}
	if out.String() != "Media "+clsU1+" created; the server is downloading it.\n" || !strings.Contains(f.writes(), `"kind":"floppy"`) {
		t.Errorf("out %q writes %q", out, f.writes())
	}
	e, _, _ = classEnv(t, f, nil)
	if err := Media(e, []string{"add", "--no-wait", "Floppy A", "https://example.org/f.img"}); err == nil || !strings.Contains(err.Error(), "its id is unknown") {
		t.Errorf("a shared one never stands in: %v", err)
	}

	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"add", "Ubuntu ISO"}, "Usage: isardvdi media add"},
		{[]string{"add", "a/b", "https://x/y"}, "Invalid name"},
		{[]string{"add", "Ubuntu ISO", "http://x/y"}, "must be https://"},
		{[]string{"add", "Ubuntu ISO", "https://x/y", "--kind", "dvd"}, "--kind must be iso or floppy"},
		{[]string{"add", "Ubuntu ISO", "https://x/y", "--kind"}, "--kind needs"},
		{[]string{"add", "Ubuntu ISO", "https://x/y", "z"}, "Too many arguments"},
		{[]string{"add", "Ubuntu ISO", "https://x/y", "--frob"}, "Unknown flag"},
	} {
		f := mediaAPI(`{"media":[]}`, `{}`)
		e, _, _ := classEnv(t, f, nil)
		if err := Media(e, c.args); err == nil || !strings.Contains(err.Error(), c.want) || f.writes() != "" {
			t.Errorf("%v: %v", c.args, err)
		}
	}
	f = mediaAPI(`{"media":[]}`, `{}`)
	e, _, _ = classEnv(t, f, map[string]string{"ISARDVDI_MEDIA_TIMEOUT": "soon"})
	if err := Media(e, []string{"add", "Ubuntu ISO", "https://x/y"}); err == nil || f.writes() != "" {
		t.Errorf("a bad ISARDVDI_MEDIA_TIMEOUT is refused before anything is created: %v", err)
	}
}

func TestMediaDesktop(t *testing.T) {
	f := mediaAPI(`{"media":[{"id":"`+clsU1+`","name":"Win11 ISO","kind":"iso","status":"Downloaded"},`+
		`{"id":"`+clsU2+`","name":"half","kind":"iso","status":"Downloading"}]}`, `{}`)
	f.routes["POST /api/v4/item/desktop/from-media"] = `{"id":"` + clsS1 + `"}`
	e, out, _ := classEnv(t, f, nil)
	if err := Media(e, []string{"desktop", "win11", "Windows install", "--os", "win11", "--net", "default,wireguard"}); err != nil {
		t.Fatal(err)
	}
	want := `POST /api/v4/item/desktop/from-media {"media_id":"` + clsU1 + `","kind":"iso","os_template":"win11","name":"Windows install","description":"",` +
		`"guest_properties":{"credentials":{"username":"","password":""},"fullscreen":false,"viewers":{"browser_vnc":{"options":null},"file_spice":{"options":null}}},` +
		`"hardware":{"boot_order":["iso"],"disk_bus":"sata","disk_size":40,"interfaces":["default","wireguard"],"memory":4,"vcpus":2,"videos":["default"],"reservables":{"vgpus":["None"]}}}`
	if w := f.writes(); w != want {
		t.Errorf("got  %s\nwant %s", w, want)
	}
	if out.String() != `Desktop "Windows install" created: `+clsS1+". It boots from the media; nothing was started.\n" {
		t.Errorf("out %q", out)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"desktop", "win11", "Windows install"}, "Usage: isardvdi media desktop"},
		{[]string{"desktop", "win11", "Windows install", "--os", "w", "--memory", "lots"}, "take whole numbers"},
		{[]string{"desktop", "win11", "Windows install", "--os", "w", "--disk", "123456"}, "take whole numbers"},
		{[]string{"desktop", "win11", "Windows install", "--os", "w", "--vcpus", "-1"}, "take whole numbers"},
		{[]string{"desktop", "win11", "Windows install", "--os"}, "--os needs a value"},
		{[]string{"desktop", "win11", "W", "--os", "w"}, "Invalid name"},
		{[]string{"desktop", "half", "Windows install", "--os", "w"}, "is not Downloaded yet"},
		{[]string{"desktop", "nothing", "Windows install", "--os", "w"}, "No media item matches"},
	} {
		f.mu.Lock()
		f.calls = nil
		f.mu.Unlock()
		if err := Media(e, c.args); err == nil || !strings.Contains(err.Error(), c.want) || f.writes() != "" {
			t.Errorf("%v: %v", c.args, err)
		}
	}
}

func TestMediaInstalls(t *testing.T) {
	f := newClassAPI()
	f.routes["GET /api/v4/items/media/installs"] = `{"installs":[{"id":"win11","name":"Microsoft Windows 11"},{"id":"ubuntu24.04","name":"Ubuntu 24.04 LTS"},{"id":"evil","name":"x\u001b[2J"}]}`
	e, out, _ := classEnv(t, f, nil)
	if err := Media(e, []string{"installs"}); err != nil {
		t.Fatal(err)
	}
	if l := strings.Split(strings.TrimSpace(out.String()), "\n"); len(l) != 4 || !strings.HasPrefix(l[0], "ID") || strings.Contains(out.String(), "\x1b") {
		t.Errorf("all:\n%s", out)
	}
	out.Reset()
	if err := Media(e, []string{"installs", "WINDOWS"}); err != nil {
		t.Fatal(err)
	}
	if l := strings.Split(strings.TrimSpace(out.String()), "\n"); len(l) != 2 || !strings.HasPrefix(l[1], "win11") {
		t.Errorf("filter, case-insensitive, header kept:\n%s", out)
	}
	out.Reset()
	if err := Media(e, []string{"installs", "ubuntu2[0-9]"}); err != nil || !strings.Contains(out.String(), "ubuntu24.04") {
		t.Errorf("a regular expression: %v\n%s", err, out)
	}
	out.Reset()
	if err := Media(e, []string{"installs", "(win"}); err != nil || !strings.Contains(out.String(), "ID") {
		t.Errorf("not a regular expression: as text: %v\n%s", err, out)
	}
}
