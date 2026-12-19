package commands

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jvidal86/isardvdi-cli/internal/api"
	"github.com/jvidal86/isardvdi-cli/internal/jsonx"
	"github.com/jvidal86/isardvdi-cli/internal/match"
	"github.com/jvidal86/isardvdi-cli/internal/sanitize"
	"github.com/jvidal86/isardvdi-cli/internal/validate"
)

// mediaAll is your own media plus the media other users shared with you, each tagged with
// "source": "mine" or "shared". The shared ones are optional (some roles or servers lack the
// endpoint): without them, only yours. Your own failing is an error, never an empty list.
func (e *Env) mediaAll() ([]*jsonx.Object, error) {
	c, err := e.API()
	if err != nil {
		return nil, err
	}
	body, err := c.Call("GET", "/api/v4/items/media", nil)
	if err != nil {
		return nil, err
	}
	read := func(b []byte) ([]any, bool) {
		v, err := jsonx.Parse(b)
		o, isObj := v.(*jsonx.Object)
		if err != nil || !isObj {
			return nil, false
		}
		switch l := o.Get("media").(type) {
		case nil:
			return nil, true
		case []any:
			return l, true
		}
		return nil, false
	}
	mine, ok := read(body)
	if !ok {
		return nil, errors.New("Unexpected answer from the server (not a list of media).")
	}
	var shared []any
	if b, err := c.Call("GET", "/api/v4/items/media/get-shared", nil); err == nil {
		if l, ok := read(b); ok {
			shared = l
		}
	}
	var out []*jsonx.Object
	for _, part := range []struct {
		l   []any
		src string
	}{{mine, "mine"}, {shared, "shared"}} {
		items, err := asObjects(part.l, "media")
		if err != nil {
			if part.src == "shared" {
				break
			}
			return nil, err
		}
		for _, m := range items {
			m.Put("source", part.src)
			out = append(out, m)
		}
	}
	return out, nil
}

// findMedia: your own media win, so a shared item named like yours never stands in for it.
func (e *Env) findMedia(query string) (string, error) {
	all, err := e.mediaAll()
	if err != nil {
		return "", err
	}
	var mine, shared []any
	ownHit := false
	for _, m := range all {
		if m.Get("source") == "mine" {
			mine = append(mine, m)
			if m.Get("id") == query || jqHasText(m.Get("name"), query) {
				ownHit = true
			}
		} else {
			shared = append(shared, m)
		}
	}
	if ownHit {
		return match.ByName("media item", mine, query, "name", validate.ID)
	}
	id, err := match.ByName("media item", shared, query, "name", validate.ID)
	if err != nil {
		return "", err
	}
	e.Notef("Using media shared by another user: %s (%s)", sanitize.Cell(jsonx.String(byID(shared, id).Get("name"))), id)
	return id, nil
}

// mediaItem is the item of all whose id is id (yours first), or nil.
func mediaItem(all []*jsonx.Object, id string) *jsonx.Object {
	for _, m := range all {
		if m.Get("id") == id {
			return m
		}
	}
	return nil
}

// mediaTimeout is ISARDVDI_MEDIA_TIMEOUT (seconds), default 3600.
func (e *Env) mediaTimeout() (time.Duration, error) {
	v := e.Getenv("ISARDVDI_MEDIA_TIMEOUT")
	if v == "" {
		return time.Hour, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 7*86400 {
		return 0, fmt.Errorf("ISARDVDI_MEDIA_TIMEOUT must be a number of seconds (got %s)", sanitize.Clean(v))
	}
	return time.Duration(n) * time.Second, nil
}

// checkName: the web UI's rule for desktop, media and template names.
func checkName(name string) error {
	if !validate.Name(name) {
		return fmt.Errorf("Invalid name \"%s\": 4-50 letters, digits, spaces, . _ -", sanitize.Clean(name))
	}
	return nil
}

// waitMedia waits until the server has the whole file. Like the other waits: only temporary
// errors are retried, server text is cleaned before printing.
func (e *Env) waitMedia(id string, timeout time.Duration) error {
	start := e.Now()
	shown := -30 * time.Second
	last := ""
	for e.Now().Sub(start) < timeout {
		all, err := e.mediaAll()
		var he *api.HTTPError
		if err != nil && !(errors.As(err, &he) && he.Temporary()) {
			return err
		}
		m := mediaItem(all, id)
		st := state(m)
		pct := 0
		if m != nil {
			if p, ok := m.Get("progress").(*jsonx.Object); ok {
				if n, ok := p.Get("received_percent").(json.Number); ok {
					if f, err := n.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
						pct = int(math.Floor(f))
					}
				}
			}
		}
		switch {
		case st == "Downloaded":
			return nil
		case strings.Contains(st, "Fail") || strings.Contains(st, "Error") || st == "Deleted":
			return fmt.Errorf("Media %s ended in state %s", id, st)
		}
		el := e.Now().Sub(start)
		if now := fmt.Sprintf("%s/%d", st, pct); now != last || el-shown >= 30*time.Second {
			fmt.Fprintf(e.Err, "  [%4ds/%ds] state=%s %d%%\n", int(el.Seconds()), int(timeout.Seconds()), st, pct)
			last, shown = now, el
		}
		e.sleep(5 * time.Second)
	}
	return fmt.Errorf("Timed out after %d s; the download goes on server-side. Check: isardvdi media status %s", int(timeout.Seconds()), id)
}

// Media: media list | status | add | desktop | installs.
func Media(e *Env, args []string) error {
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "list", "ls":
		return e.mediaList()
	case "status":
		return e.mediaStatus(args)
	case "add":
		return e.mediaAdd(args)
	case "desktop":
		return e.mediaDesktop(args)
	case "installs":
		return e.mediaInstalls(args)
	}
	return errors.New("Usage: isardvdi media list|status|add|desktop|installs (see: isardvdi help)")
}

func (e *Env) mediaList() error {
	all, err := e.mediaAll()
	if err != nil {
		return err
	}
	rows := [][]string{{"NAME", "KIND", "STATUS", "SOURCE", "ID"}}
	for _, m := range all {
		st := ""
		if s := m.Get("status"); s != nil {
			st = jsonx.String(s)
		}
		if st == "Downloading" {
			var pct any = json.Number("0")
			if p, ok := m.Get("progress").(*jsonx.Object); ok {
				pct = jsonx.Or(p.Get("received_percent"), pct)
			}
			st += " " + jsonx.String(pct) + "%"
		}
		rows = append(rows, []string{jsonx.String(m.Get("name")), jsonx.String(m.Get("kind")), st,
			jsonx.String(m.Get("source")), jsonx.String(m.Get("id"))})
	}
	return printColumns(e.Out, rows)
}

func (e *Env) mediaStatus(args []string) error {
	if len(args) < 1 {
		return errors.New("Usage: isardvdi media status <name|id>")
	}
	id, err := e.findMedia(args[0])
	if err != nil {
		return err
	}
	all, err := e.mediaAll()
	if err != nil {
		return err
	}
	for _, m := range all {
		if m.Get("id") == id {
			b, err := jsonx.Pretty(m)
			if err != nil {
				return err
			}
			e.Out.Write(b)
		}
	}
	return nil
}

// mediaAdd registers a media. The server downloads the file itself: IsardVDI has no upload.
func (e *Env) mediaAdd(args []string) error {
	kind, wait, name, url := "iso", true, "", ""
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--kind":
			if i+1 >= len(args) {
				return errors.New("--kind needs iso|floppy")
			}
			i++
			kind = args[i]
		case a == "--no-wait":
			wait = false
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("Unknown flag: %s", sanitize.Clean(a))
		case name == "":
			name = a
		case url == "":
			url = a
		default:
			return errors.New("Too many arguments")
		}
	}
	if url == "" {
		return errors.New("Usage: isardvdi media add <name> <https-url> [--kind iso|floppy] [--no-wait]")
	}
	if err := checkName(name); err != nil {
		return err
	}
	if !strings.HasPrefix(url, "https://") {
		return errors.New("The URL must be https:// (IsardVDI rejects anything else)")
	}
	if kind != "iso" && kind != "floppy" {
		return errors.New("--kind must be iso or floppy")
	}
	timeout, err := e.mediaTimeout() // before creating anything
	if err != nil {
		return err
	}
	req := jsonx.NewObject()
	req.Put("name", name)
	req.Put("description", "")
	req.Put("kind", kind)
	req.Put("url", url)
	req.Put("hypervisors_pools", []any{"default"})
	allowed := jsonx.NewObject()
	allowed.Put("users", false)
	allowed.Put("groups", false)
	req.Put("allowed", allowed)
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	c, err := e.API()
	if err != nil {
		return err
	}
	resp, err := c.Call("POST", "/api/v4/item/media", body)
	if err != nil {
		return err
	}
	id := answerID(resp)
	// No id in the answer: only an exact name among your own media is trusted.
	if id == "" {
		if all, err := e.mediaAll(); err == nil {
			var hits []*jsonx.Object
			for _, m := range all {
				if m.Get("source") == "mine" && m.Get("name") == name {
					hits = append(hits, m)
				}
			}
			if len(hits) == 1 {
				id = sanitize.Cell(jsonx.String(hits[0].Get("id")))
			}
		}
	}
	if id == "" {
		return errors.New("Media created, but its id is unknown; find it with: isardvdi media list")
	}
	fmt.Fprintf(e.Out, "Media %s created; the server is downloading it.\n", id)
	if wait {
		if err := e.waitMedia(id, timeout); err != nil {
			return err
		}
		fmt.Fprintf(e.Out, "Downloaded: %s\n", id)
	}
	return nil
}

// answerID is the "id" of a creation's answer, cleaned, or "".
func answerID(body []byte) string {
	v, err := jsonx.Parse(body)
	o, ok := v.(*jsonx.Object)
	if err != nil || !ok || !jsonx.Truthy(o.Get("id")) {
		return ""
	}
	return sanitize.Cell(jsonx.String(o.Get("id")))
}

var mediaNumberRe = regexp.MustCompile(`^[0-9]+$`)

// mediaDesktop makes a desktop that boots from a media, e.g. to install an OS. SATA by
// default: Windows Setup has no virtio driver and would find no disk.
func (e *Env) mediaDesktop(args []string) error {
	media, name := "", ""
	opt := map[string]string{"--os": "", "--memory": "4", "--vcpus": "2", "--disk": "40",
		"--bus": "sata", "--boot": "iso", "--net": "default"}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if _, isOpt := opt[a]; isOpt {
			if i+1 >= len(args) {
				return fmt.Errorf("%s needs a value", a)
			}
			i++
			opt[a] = args[i]
			continue
		}
		switch {
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("Unknown flag: %s", sanitize.Clean(a))
		case media == "":
			media = a
		case name == "":
			name = a
		default:
			return errors.New("Too many arguments")
		}
	}
	if name == "" || opt["--os"] == "" {
		return errors.New("Usage: isardvdi media desktop <media> <desktop-name> --os <id> [options]\nSee 'isardvdi media installs' for --os ids.")
	}
	if err := checkName(name); err != nil {
		return err
	}
	num := func(k string, digits int) (int, bool) {
		v := opt[k]
		if !mediaNumberRe.MatchString(v) || len(v) > digits {
			return 0, false
		}
		n, err := strconv.Atoi(v)
		return n, err == nil
	}
	mem, ok1 := num("--memory", 4)
	cpus, ok2 := num("--vcpus", 3)
	disk, ok3 := num("--disk", 5)
	if !ok1 || !ok2 || !ok3 {
		return errors.New("--memory, --vcpus and --disk take whole numbers (GB, count, GB).")
	}
	id, err := e.findMedia(media)
	if err != nil {
		return err
	}
	all, err := e.mediaAll()
	if err != nil {
		return err
	}
	m := mediaItem(all, id)
	if m == nil || m.Get("status") != "Downloaded" {
		return fmt.Errorf("Media %s is not Downloaded yet", id)
	}
	creds := jsonx.NewObject()
	creds.Put("username", "")
	creds.Put("password", "")
	viewers := jsonx.NewObject()
	for _, v := range []string{"browser_vnc", "file_spice"} {
		o := jsonx.NewObject()
		o.Put("options", nil)
		viewers.Put(v, o)
	}
	guest := jsonx.NewObject()
	guest.Put("credentials", creds)
	guest.Put("fullscreen", false)
	guest.Put("viewers", viewers)
	var nets []any
	for _, n := range strings.Split(opt["--net"], ",") {
		nets = append(nets, n)
	}
	reserv := jsonx.NewObject()
	reserv.Put("vgpus", []any{"None"})
	hw := jsonx.NewObject()
	hw.Put("boot_order", []any{opt["--boot"]})
	hw.Put("disk_bus", opt["--bus"])
	hw.Put("disk_size", disk)
	hw.Put("interfaces", nets)
	hw.Put("memory", mem)
	hw.Put("vcpus", cpus)
	hw.Put("videos", []any{"default"})
	hw.Put("reservables", reserv)
	req := jsonx.NewObject()
	req.Put("media_id", id)
	req.Put("kind", jsonx.String(m.Get("kind")))
	req.Put("os_template", opt["--os"])
	req.Put("name", name)
	req.Put("description", "")
	req.Put("guest_properties", guest)
	req.Put("hardware", hw)
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	c, err := e.API()
	if err != nil {
		return err
	}
	resp, err := c.Call("POST", "/api/v4/item/desktop/from-media", body)
	if err != nil {
		return err
	}
	created := ""
	if nid := answerID(resp); nid != "" {
		created = ": " + nid
	}
	fmt.Fprintf(e.Out, "Desktop \"%s\" created%s. It boots from the media; nothing was started.\n", name, created)
	return nil
}

// mediaInstalls lists the OS profiles for 'media desktop --os' (libosinfo ids such as win11,
// ubuntu24.04). FILTER is a case-insensitive regular expression on each line (or plain text
// if it isn't one); the header always stays.
func (e *Env) mediaInstalls(args []string) error {
	o, err := e.getJSONObject("/api/v4/items/media/installs", "a list of installs")
	if err != nil {
		return err
	}
	l, ok := o.Get("installs").([]any)
	if !ok {
		return errors.New("Unexpected answer from the server (not a list of installs).")
	}
	items, err := asObjects(l, "installs")
	if err != nil {
		return err
	}
	rows := [][]string{{"ID", "NAME"}}
	for _, it := range items {
		rows = append(rows, []string{jsonx.String(it.Get("id")), jsonx.String(it.Get("name"))})
	}
	var buf bytes.Buffer
	if err := printColumns(&buf, rows); err != nil {
		return err
	}
	if len(args) == 0 {
		_, err := e.Out.Write(buf.Bytes())
		return err
	}
	re, err := regexp.Compile("(?i)^ID|" + args[0])
	if err != nil {
		re = regexp.MustCompile("(?i)^ID|" + regexp.QuoteMeta(args[0]))
	}
	for _, line := range strings.SplitAfter(buf.String(), "\n") {
		if line != "" && re.MatchString(strings.TrimSuffix(line, "\n")) {
			fmt.Fprint(e.Out, line)
		}
	}
	return nil
}

func init() {
	register(Spec{Name: "media", Order: HelpOrder("media"), Run: Media,
		Help: `media list
    Your media plus media shared with you (name, kind, status, mine/shared, id).
media status <name|id>
    One media item as JSON (status, download progress).
media add <name> <https-url> [--kind iso|floppy] [--no-wait]
    Register a media. IsardVDI has no upload: the server downloads the URL itself, so it
    must be reachable from the internet (e.g. a presigned S3 link). Waits until
    "Downloaded" (ISARDVDI_MEDIA_TIMEOUT: seconds to wait, default 3600).
media installs [FILTER]
    OS profiles for --os (win10, win11, ubuntu24.04, ...).
media desktop <media> <desktop-name> --os ID [--memory GB] [--vcpus N] [--disk GB]
      [--bus sata|virtio|ide|default] [--boot iso|disk|pxe] [--net ID[,ID]]
    New desktop that boots from the media, to install an OS. Defaults: 4 GB, 2 vCPU,
    40 GB, sata (Windows Setup has no virtio driver), boot iso, net default.`})
}
