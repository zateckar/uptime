package web

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"
)

//go:embed templates/*.html static/*
var files embed.FS

var sprintf = fmt.Sprintf

// St is a state shown with a symbol, so colour is never the only cue.
type St struct{ Class, Text string }

func (s St) Icon() string {
	return map[string]string{"up": "●", "failing": "▲", "down": "✕", "paused": "‖", "wait": "○"}[s.Class]
}

func good(t string) St  { return St{"up", t} }
func bad(t string) St   { return St{"down", t} }
func warn(t string) St  { return St{"failing", t} }
func quiet(t string) St { return St{"wait", t} }

type option struct {
	Value, Text string
	Selected    bool
}

// field is one labelled control of a form.
type field struct {
	Name, Label, Type, Value, Hint, Err, Auto, Placeholder string
	Min, Max                                               int
	Options                                                []option
	Optional                                               bool
}

func (f field) Describes() string {
	var ids []string
	if f.Hint != "" {
		ids = append(ids, "h-"+f.Name)
	}
	if f.Err != "" {
		ids = append(ids, "e-"+f.Name)
	}
	return strings.Join(ids, " ")
}

type page struct {
	Title                          string
	User                           ctxUser
	Tab                            string
	Window                         bool // a small centred window instead of a full page
	Flash                          string
	FlashOK                        bool
	Foot                           []string
	Updated                        string
	CSS, JS, Icon, ChartJS, VarsJS string
	Reveal                         bool
	D                              any
}

var (
	assets     = map[string][]byte{}
	compressed = map[string][]byte{}
	hashes     = map[string]string{}
	pages      = map[string]*template.Template{}
)

func init() {
	list, err := fs.ReadDir(files, "static")
	if err != nil {
		panic(err)
	}
	for _, f := range list {
		b, _ := files.ReadFile("static/" + f.Name())
		h := sha256.Sum256(b)
		assets[f.Name()], hashes[f.Name()] = b, hex.EncodeToString(h[:8])
		if len(b) > 1000 {
			compressed[f.Name()] = gzipBytes(b)
		}
	}
	base := template.Must(template.ParseFS(files, "templates/base.html"))
	list, _ = fs.ReadDir(files, "templates")
	for _, f := range list {
		if f.Name() != "base.html" {
			pages[strings.TrimSuffix(f.Name(), ".html")] = template.Must(template.Must(base.Clone()).ParseFS(files, "templates/"+f.Name()))
		}
	}
}

func asset(name string) string { return "/static/" + name + "?" + hashes[name] }

func static(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	b, ok := assets[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", map[string]string{".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml"}[path.Ext(name)])
	if r.URL.RawQuery == hashes[name] {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	w.Header().Add("Vary", "Accept-Encoding")
	if zipped := compressed[name]; zipped != nil && acceptsGzip(r) {
		w.Header().Set("Content-Encoding", "gzip")
		b = zipped
	}
	w.Write(b)
}

var compressors = sync.Pool{New: func() any { return gzip.NewWriter(nil) }}

func gzipBytes(data []byte) []byte {
	var out bytes.Buffer
	z := compressors.Get().(*gzip.Writer)
	z.Reset(&out)
	z.Write(data)
	z.Close()
	z.Reset(nil)
	compressors.Put(z)
	return out.Bytes()
}

func acceptsGzip(r *http.Request) bool {
	for _, encoding := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		if strings.EqualFold(strings.TrimSpace(encoding), "gzip") {
			return true
		}
	}
	return false
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, p page) error {
	p.CSS, p.JS, p.Icon = asset("app.css"), asset("app.js"), asset("icon.svg")
	if p.User.Can(2) && (p.Tab == "variables" || p.Tab == "channels" || p.Tab == "monitors") {
		p.VarsJS = asset("variables.js")
		p.Reveal = p.User.Can(3) && len(s.Cfg.RevealHash) > 0
	}
	if name == "monitors" {
		p.ChartJS = asset("chart.js")
	}
	if p.Flash == "" {
		p.Flash, p.FlashOK = s.takeFlash(w, r)
	}
	if p.Updated == "" {
		p.Updated = s.now().In(p.User.Location()).Format("15:04")
	}
	var b bytes.Buffer
	if key := r.Header.Get("X-Live"); key != "" && r.Method == "GET" && (name == "monitors" || name == "incidents") {
		if err := renderLive(&b, w.Header(), pages[name], key, p); err != nil {
			return err
		}
		if b.Len() == 0 {
			status = http.StatusNoContent
		}
	} else if err := pages[name].ExecuteTemplate(&b, "base", p); err != nil {
		return err
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Add("Vary", "Accept-Encoding")
	data := b.Bytes()
	if len(data) > 1000 && acceptsGzip(r) {
		data = gzipBytes(data)
		h.Set("Content-Encoding", "gzip")
	}
	if r.Method == "GET" && p.User.ID != 0 && !p.User.started.IsZero() {
		h.Set("Server-Timing", fmt.Sprintf("app;dur=%.2f", float64(time.Since(p.User.started))/float64(time.Millisecond)))
	}
	w.WriteHeader(status)
	w.Write(data)
	return nil
}

// Only send fragments that differ from this tab's last refresh. No user
// data or rendered pages are cached on the server. Normal links still work.
func renderLive(b *bytes.Buffer, h http.Header, t *template.Template, key string, p page) error {
	prior := strings.SplitN(key, ",", 3)
	var versions []string
	for _, name := range []string{"detail", "tiles", "foot"} {
		if t.Lookup(name) == nil {
			continue
		}
		data, input := p.D, p.D
		if name == "foot" {
			data, input = p, []any{p.Foot, p.Updated}
		} else if d, ok := p.D.(monitorData); ok {
			input = d.liveInputs(name, p.User.TZ)
		}
		// Compare the data before running templates or drawing any SVG.
		raw, err := json.Marshal(input)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		version := hex.EncodeToString(sum[:8])
		i := len(versions)
		versions = append(versions, version)
		if i >= len(prior) || version != prior[i] {
			if err := t.ExecuteTemplate(b, name, data); err != nil {
				return err
			}
		}
		if key == "switch" {
			break
		}
	}
	h.Set("X-Live", strings.Join(versions, ","))
	return nil
}

type messageData struct{ Text, Link, LinkText string }

func (s *Server) message(w http.ResponseWriter, r *http.Request, u ctxUser, status int, title, text string) {
	d := messageData{text, "/", "Go to monitors"}
	if err := s.render(w, r, status, "message", page{Title: title, User: u, Window: true, D: d}); err != nil {
		log.Printf("render message: %v", err)
		http.Error(w, title, status)
	}
}

// clock formats times for one user.
type clock struct {
	loc *time.Location
	now int64
}

func (s *Server) clock(u ctxUser) clock { return clock{u.Location(), s.now().Unix()} }

func (c clock) at(t int64) time.Time { return time.Unix(t, 0).In(c.loc) }
func (c clock) date(t int64) string  { return c.at(t).Format("2 Jan 2006") }
func (c clock) time(t int64) string  { return c.at(t).Format("15:04") }

// when adds the year only if it is not the current one.
func (c clock) when(t int64) string {
	if c.at(t).Year() != c.at(c.now).Year() {
		return c.at(t).Format("2 Jan 2006 15:04")
	}
	return c.at(t).Format("2 Jan 15:04")
}

// soon formats a time within the next day or so.
func (c clock) soon(t int64) string {
	if c.date(t) == c.date(c.now) {
		return c.time(t)
	}
	return c.when(t)
}

func plural(n int64, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func daysLeft(end, now int64) string { return plural((end-now)/86400, "day left", "days left") }
