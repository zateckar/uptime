// Command monitor watches HTTP(S) addresses and reports failures.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata" // the image has no time zone files

	"monitor/internal/alert"
	"monitor/internal/auth"
	"monitor/internal/config"
	"monitor/internal/engine"
	"monitor/internal/enrich"
	"monitor/internal/monitors"
	"monitor/internal/probe"
	"monitor/internal/secret"
	"monitor/internal/store"
	"monitor/internal/web"
)

const usage = `Usage: monitor [command]

  serve              run the app (default)
  healthcheck        exit with 0 if the app answers
  backup FILE        copy the database to FILE, or to standard output if FILE is -; the app may keep running
  restore FILE       replace the database with a backup, read from standard input if FILE is -; stop the app first
  reset-password USER
                     give a user a new password and end their sessions; the app may keep running
  generate-reveal-key  print a new reveal key and its configuration hash
  rotate-key         encrypt all secrets with MONITOR_NEW_KEY or MONITOR_NEW_KEY_FILE; stop the app first
`

var errInUse = errors.New("another process is using this database. Stop it first")

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	args := os.Args[1:]
	if len(args) == 0 {
		args = []string{"serve"}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch {
	case args[0] == "serve" && len(args) == 1:
		err = serve(ctx, os.Getenv)
	case args[0] == "healthcheck" && len(args) == 1:
		err = healthcheck(os.Getenv)
	case args[0] == "backup" && len(args) == 2:
		err = backup(ctx, os.Getenv, args[1], os.Stdout)
	case args[0] == "restore" && len(args) == 2:
		if err = restore(ctx, os.Getenv, args[1], os.Stdin); err == nil {
			fmt.Println("The backup is restored. Start the app; everyone needs to sign in again.")
		}
	case args[0] == "reset-password" && len(args) == 2:
		err = resetPassword(ctx, os.Getenv, args[1])
	case args[0] == "generate-reveal-key" && len(args) == 1:
		err = generateRevealKey(os.Stdout)
	case args[0] == "rotate-key" && len(args) == 1:
		err = rotateKey(ctx, os.Getenv)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "monitor:", err)
		os.Exit(1)
	}
}

func generateRevealKey(w io.Writer) error {
	key := rand.Text()
	_, err := fmt.Fprintf(w, "Reveal key (save privately): %s\nMONITOR_REVEAL_KEY_HASH=%x\n", key, sha256.Sum256([]byte(key)))
	return err
}

func dbPath(getenv func(string) string) string {
	if p := getenv("MONITOR_DB"); p != "" {
		return p
	}
	return "/data/monitor.db"
}

func healthcheck(getenv func(string) string) error {
	listen := getenv("MONITOR_LISTEN")
	if listen == "" {
		listen = ":8080"
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	c := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{}} // never through a proxy
	resp, err := c.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the app answered with status %d", resp.StatusCode)
	}
	return nil
}

func backup(ctx context.Context, getenv func(string) string, target string, stdout io.Writer) error {
	if target == "-" {
		return store.BackupTo(ctx, dbPath(getenv), stdout)
	}
	return store.Backup(ctx, dbPath(getenv), target)
}

func readBox(getenv func(string) string, name string) (*secret.Box, error) {
	key, err := config.ReadKey(getenv, name)
	if err != nil {
		return nil, err
	}
	return secret.New(key)
}

func restore(ctx context.Context, getenv func(string) string, source string, stdin io.Reader) error {
	box, err := readBox(getenv, "MONITOR_KEY")
	if err != nil {
		return err
	}
	if source != "-" {
		f, err := os.Open(source)
		if err != nil {
			return err
		}
		defer f.Close()
		stdin = f
	}
	path := dbPath(getenv)
	lock, err := lockFile(path + ".lock")
	if err != nil {
		return err
	}
	defer lock.Close()
	return store.Restore(ctx, path, stdin, box)
}

func resetPassword(ctx context.Context, getenv func(string) string, login string) error {
	box, err := readBox(getenv, "MONITOR_KEY")
	if err != nil {
		return err
	}
	path := dbPath(getenv)
	if _, err := os.Stat(path); err != nil {
		return err
	}
	db, err := store.Open(path, box)
	if err != nil {
		return err
	}
	defer db.Close()
	password, err := (&auth.Auth{DB: db, Box: box}).ResetPassword(ctx, login)
	if err == nil {
		fmt.Printf("New password for %s: %s\nSign in and change it on the Account page.\n", login, password)
	}
	return err
}

func rotateKey(ctx context.Context, getenv func(string) string) error {
	old, err := readBox(getenv, "MONITOR_KEY")
	if err != nil {
		return err
	}
	new, err := readBox(getenv, "MONITOR_NEW_KEY")
	if err != nil {
		return err
	}
	path := dbPath(getenv)
	if _, err := os.Stat(path); err != nil {
		return err
	}
	lock, err := lockFile(path + ".lock")
	if err != nil {
		return err
	}
	defer lock.Close()
	db, err := store.Open(path, old)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.RotateKey(ctx, old, new); err != nil {
		return err
	}
	fmt.Println("All secrets now use the new key. Start the app with it, and keep the old key for old backups.")
	return nil
}

// app is the running program.
type app struct {
	cfg    config.Config
	lock   *os.File
	db     *store.DB
	auth   *auth.Auth
	engine *engine.Engine
	prober *probe.Prober
	outbox *alert.Outbox
	enrich *enrich.Enricher
	web    *web.Server
}

func newApp(cfg config.Config) (*app, error) {
	box, err := secret.New(cfg.Key)
	if err != nil {
		return nil, err
	}
	lock, err := lockFile(cfg.DB + ".lock")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", cfg.DB, err)
	}
	db, err := store.Open(cfg.DB, box)
	if err != nil {
		lock.Close()
		return nil, fmt.Errorf("%s: %w", cfg.DB, err)
	}
	a := &app{cfg: cfg, lock: lock, db: db, auth: &auth.Auth{DB: db, Box: box}}
	repo, channels := &monitors.Repo{DB: db, Box: box}, &alert.Channels{DB: db, Box: box}
	prober := &probe.Prober{PublicDNS: cfg.PublicDNS, Policy: probe.Policy{Allow: cfg.AllowCIDRs}}
	a.prober = prober
	prober.Cache = probe.NewDNSCache(cfg.DNSCacheTTL)
	repo.OnSave = prober.Cache.Invalidate
	if cfg.Debug {
		prober.Debug = slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	a.outbox = &alert.Outbox{Channels: channels, BaseURL: cfg.URL.String()}
	a.engine = &engine.Engine{DB: db, Repo: repo, Trends: &engine.Trends{DB: db}, Probe: prober.Do, Wake: a.outbox.Wake}
	a.enrich = &enrich.Enricher{DB: db, Client: enrich.SafeClient()}
	a.web = &web.Server{Cfg: cfg, DB: db, Auth: a.auth, Repo: repo, Engine: a.engine, Channels: channels, Outbox: a.outbox, Enricher: a.enrich}
	a.web.DNSCache = prober.Cache
	if cfg.OIDC != nil {
		a.web.OIDC = auth.NewProvider(*cfg.OIDC, cfg.URL.String()+"/oidc/callback", nil, nil)
	}
	return a, nil
}

func (a *app) close() {
	a.db.Close()
	a.lock.Close()
}

// background runs checks, alerts and maintenance until ctx ends.
func (a *app) background(ctx context.Context) {
	var wg sync.WaitGroup
	for name, run := range map[string]func(context.Context) error{"checks": a.engine.Run, "alerts": a.outbox.Run, "details": a.enrich.Run, "maintenance": a.maintain, "DNS cache": a.prober.RefreshDNS} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				err := run(ctx)
				if ctx.Err() != nil {
					return
				}
				log.Printf("%s stopped and will start again: %v", name, err)
				select {
				case <-ctx.Done():
				case <-time.After(5 * time.Second):
				}
			}
		}()
	}
	wg.Wait()
}

func (a *app) maintain(ctx context.Context) error {
	for {
		if err := errors.Join(a.engine.Trends.Roll(ctx, time.Now().Unix()), a.auth.Cleanup(ctx)); err != nil && ctx.Err() == nil {
			log.Printf("maintenance failed: %v", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(15 * time.Minute):
		}
	}
}

func serve(ctx context.Context, getenv func(string) string) error {
	cfg, err := config.Load(getenv)
	if err != nil {
		return err
	}
	a, err := newApp(cfg)
	if err != nil {
		return err
	}
	defer a.close()
	token, err := a.auth.SetupToken(ctx)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: a.web.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10}
	log.Printf("listening on %s, serving %s", ln.Addr(), cfg.URL)
	if o := cfg.OIDC; o != nil && !o.Restricted() {
		log.Print("single sign-on has no allowlist: people without an account need an invitation")
	}
	if token != "" {
		fmt.Printf("Open %s/setup?token=%s to create the first account\n", cfg.URL, token)
	}

	bg, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { a.background(bg); close(done) }()
	failed := make(chan error, 1)
	go func() { failed <- srv.Serve(ln) }()
	select {
	case err = <-failed:
	case <-ctx.Done():
		log.Print("stopping")
		c, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		srv.Shutdown(c)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		log.Print("some background work did not stop in time")
	}
	return err
}
