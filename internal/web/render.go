package web

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"path"
	"strings"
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
	Title   string
	User    ctxUser
	Tab     string
	Window  bool // a small centred window instead of a full page
	Flash   string
	FlashOK bool
	Foot    []string
	Updated string
	CSS, JS string
	D       any
}

var (
	assets = map[string][]byte{}
	hashes = map[string]string{}
	pages  = map[string]*template.Template{}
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
	send(w, r, http.StatusOK, b)
}

// send compresses the response when the browser supports it.
func send(w http.ResponseWriter, r *http.Request, status int, b []byte) {
	w.Header().Add("Vary", "Accept-Encoding")
	if len(b) > 1000 && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(status)
		z := gzip.NewWriter(w)
		z.Write(b)
		z.Close()
		return
	}
	w.WriteHeader(status)
	w.Write(b)
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, p page) error {
	p.CSS, p.JS = asset("app.css"), asset("app.js")
	if p.Flash == "" {
		p.Flash, p.FlashOK = s.takeFlash(w, r)
	}
	if p.Updated == "" {
		p.Updated = s.now().In(p.User.Location()).Format("15:04")
	}
	var b bytes.Buffer
	if err := pages[name].ExecuteTemplate(&b, "base", p); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	send(w, r, status, b.Bytes())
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
