package probe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"monitor/internal/check"
	"monitor/internal/monitors"
	"monitor/internal/variables"
)

const maxBody = 2 << 20

// Cert describes the certificate a server presented, valid or not.
type Cert struct {
	NotBefore, NotAfter                              time.Time
	Subject, Issuer, Serial, Protocol, Cipher, Error string
	SANs                                             []string
	Fingerprint                                      [32]byte
}

type Result struct {
	resolver string
	SkipAAAA string
	check.Check
	Cert *Cert // of the monitored address itself, nil if none was seen
}

type Prober struct {
	Cache     *DNSCache
	Debug     *slog.Logger
	sequence  atomic.Uint64
	PublicDNS bool
	retryDNS  [2]atomic.Int64
	dnsDial   func(context.Context, string, string) (net.Conn, error)
	Policy    Policy
	Lookup    func(context.Context, string) ([]netip.Addr, error)               // optional lookup override
	Dial      func(ctx context.Context, network, addr string) (net.Conn, error) // plain dialer when nil
	Roots     *x509.CertPool                                                    // system roots when nil
}

// failure carries the code of the phase that failed.
type failure uint16

func (f failure) Error() string { return check.Reason(uint16(f)) }

// Do runs the check. It always returns a result.
func (p *Prober) Do(ctx context.Context, m monitors.Monitor) Result {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(m.Timeout)*time.Second)
	defer cancel()
	res := Result{SkipAAAA: m.SkipAAAA, Check: check.Check{At: start.Unix()}}
	if p.Debug != nil {
		logger := p.Debug.With("check", p.sequence.Add(1), "workspace", m.Workspace, "monitor", m.ID, "revision", m.Revision)
		ctx = context.WithValue(ctx, debugKey{}, logger)
		defer func() {
			logger.Debug("check.complete", "ok", res.OK(), "reason", check.Reason(res.Code), "total_us", time.Since(start).Microseconds())
		}()
	}
	code, err := p.follow(ctx, m, &res)
	if err != nil {
		var f failure
		switch {
		case ctx.Err() != nil:
			f = failure(check.CodeTimeout)
		case !errors.As(err, &f):
			f = failure(check.CodeProtocol)
		}
		res.Code = check.Failed | uint16(f)
		return res
	}
	res.Code = code
	return res
}

// follow requests the address and any redirects. Every hop is resolved and
// checked against the policy again.
func (p *Prober) follow(ctx context.Context, m monitors.Monitor, res *Result) (uint16, error) {
	u, err := url.Parse(m.URL)
	if err != nil {
		return 0, err
	}
	method, headers, payload := m.Method, m.Headers, m.Body
	var before time.Duration
	var hide redact
	if p.Debug != nil {
		hide = redactor(m.SecretValues)
	}
	for hop := 0; ; hop++ {
		start := time.Now()
		res.Phases = [check.Phases]uint32{check.Redirects: check.Ms(before)}
		hopCtx := ctx
		if logger := debugLog(ctx); logger != nil {
			logger = logger.With("hop", hop, "origin", hide(monitors.Origin(u)), "url", hide(u.String()))
			hopCtx = context.WithValue(ctx, debugKey{}, logger)
		}
		resp, body, cert, err := p.hop(hopCtx, u, method, headers, payload, res, m.Workspace, m.ID, hide, m.Timeout)
		if logger := debugLog(hopCtx); logger != nil {
			logResponse(logger, resp, body, err, time.Since(start), hide)
		}
		if hop == 0 {
			res.Cert = cert
		}
		if resp == nil {
			return 0, err
		}
		next := ""
		if m.Redirects > 0 {
			next = location(resp)
		}
		if next == "" {
			status := uint16(resp.StatusCode)
			switch {
			case !monitors.StatusOK(m.Expect, resp.StatusCode):
				return check.Failed | status, nil
			case err != nil:
				return 0, err
			case m.Keyword != "" && !bytes.Contains(body, []byte(m.Keyword)):
				return 0, failure(check.CodeKeyword)
			}
			return status, nil
		}
		to, err := u.Parse(next)
		if err != nil || hop >= m.Redirects || to.Hostname() == "" || to.User != nil || !monitors.ValidPort(to.Port()) ||
			(to.Scheme != "https" && (to.Scheme != "http" || u.Scheme == "https")) {
			return 0, failure(check.CodeRedirect)
		}
		for _, rules := range m.SecretRules {
			if monitors.Origin(to) != monitors.Origin(u) || !variables.Allowed(rules, to) {
				return 0, failure(check.CodeRedirect)
			}
		}
		if s := resp.StatusCode; (s == 301 || s == 302 || s == 303) && method != "HEAD" {
			method = "GET"
			if payload != "" {
				payload = ""
				// Don't mutate the settings shared by subsequent checks.
				var kept []monitors.Header
				for _, h := range headers {
					if !strings.HasPrefix(strings.ToLower(h.Name), "content-") {
						kept = append(kept, h)
					}
				}
				headers = kept
			}
		}
		if monitors.Origin(to) != monitors.Origin(u) {
			// A 307/308 requires replaying the body. Never send it to another site.
			if payload != "" {
				return 0, failure(check.CodeRedirect)
			}
			headers = nil
		}
		before += time.Since(start)
		u = to
	}
}

func location(r *http.Response) string {
	switch r.StatusCode {
	case 301, 302, 303, 307, 308:
		return r.Header.Get("Location")
	}
	return ""
}

// hop makes one request. When the response headers arrived, resp is set even
// if reading the body failed.
func (p *Prober) hop(ctx context.Context, u *url.URL, method string, headers []monitors.Header, payload string, result *Result, workspace, id int64, hide redact, timeout int) (*http.Response, []byte, *Cert, error) {
	ph := &result.Phases
	logger := debugLog(ctx)
	var fields http.Header
	var fieldMu sync.Mutex
	if logger != nil {
		fields = make(http.Header)
		defer func() {
			fieldMu.Lock()
			defer fieldMu.Unlock()
			if len(fields) == 0 {
				fields.Set("Host", u.Host)
				fields.Set("User-Agent", "monitor/1")
				for _, h := range headers {
					fields.Set(h.Name, h.Value)
				}
			}
			logger.Debug("request", "method", method, "headers", hide.headers(fields), "body", hide(payload), "body_bytes", len(payload), "custom_headers", len(headers), "timeout_s", timeout)
		}()
	}
	conn, err := p.connect(ctx, u, result, workspace, id)
	if err != nil {
		return nil, nil, nil, err
	}
	defer conn.Close()

	var cert *Cert
	if u.Scheme == "https" {
		t := time.Now()
		var verify time.Duration
		var timing *tlsTimingConn
		if logger != nil {
			timing = &tlsTimingConn{Conn: conn, start: t}
			conn = timing
		}
		tc := tls.Client(conn, p.tlsConfig(u.Hostname(), &cert, &verify))
		err = tc.HandshakeContext(ctx)
		elapsed := time.Since(t)
		ph[check.TLS] = check.Ms(elapsed)
		if logger != nil {
			cs := tc.ConnectionState()
			logger.Debug("tls", "first_record_us", timing.first.Microseconds(), "verify_us", verify.Microseconds(), "resumed", cs.DidResume, "tls_us", elapsed.Microseconds(), "version", tls.VersionName(cs.Version), "cipher", tls.CipherSuiteName(cs.CipherSuite), "result", outcome(err))
		}
		if err != nil {
			return nil, nil, cert, failure(check.CodeTLS)
		}
		conn = tc
	}

	// The transport gets exactly the connection made above.
	var once sync.Once
	give := func(context.Context, string, string) (net.Conn, error) {
		var c net.Conn
		once.Do(func() { c = conn })
		if c == nil {
			return nil, errors.New("connection already used")
		}
		return c, nil
	}
	tr := &http.Transport{DialContext: give, DialTLSContext: give, DisableKeepAlives: true, ForceAttemptHTTP2: true, MaxResponseHeaderBytes: 256 << 10}
	defer tr.CloseIdleConnections()

	var mu sync.Mutex
	sent, first := time.Now(), time.Time{}
	trace := &httptrace.ClientTrace{
		WroteRequest:         func(httptrace.WroteRequestInfo) { mu.Lock(); sent = time.Now(); mu.Unlock() },
		GotFirstResponseByte: func() { mu.Lock(); first = time.Now(); mu.Unlock() },
	}
	if logger != nil {
		trace.WroteHeaderField = func(key string, values []string) {
			fieldMu.Lock()
			defer fieldMu.Unlock()
			for _, v := range values {
				fields.Add(key, v)
			}
		}
	}
	var reader io.Reader
	if payload != "" {
		reader = strings.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), method, u.String(), reader)
	if err != nil {
		return nil, nil, cert, err
	}
	req.Header.Set("User-Agent", "monitor/1")
	for _, h := range headers {
		req.Header.Set(h.Name, h.Value)
	}
	resp, err := tr.RoundTrip(req)
	mu.Lock()
	if first.IsZero() {
		first = time.Now()
	}
	firstByte, ttfb := first, first.Sub(sent)
	ph[check.TTFB] = check.Ms(ttfb)
	mu.Unlock()
	if err != nil {
		return nil, nil, cert, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	download := time.Since(firstByte)
	ph[check.Download] = check.Ms(download)
	if logger != nil {
		logger.Debug("timing", "ttfb_us", ttfb.Microseconds(), "download_us", download.Microseconds())
	}
	return resp, body, cert, err
}

// Retry a failed cached connection only before sending any HTTP bytes.
func (p *Prober) connect(ctx context.Context, u *url.URL, result *Result, workspace, id int64) (net.Conn, error) {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	host := u.Hostname()
	logger := debugLog(ctx)
	var dns, tcp time.Duration
	for attempt := 0; ; attempt++ {
		start := time.Now()
		var addrs []netip.Addr
		var use dnsUse
		var err error
		if a, parseErr := netip.ParseAddr(host); parseErr == nil {
			addrs, err = p.allowed([]netip.Addr{a})
		} else {
			name := strings.ToLower(host)
			key := dnsKey{workspace, name, strings.Contains("\n"+result.SkipAAAA, "\n"+strings.TrimSuffix(name, ".")+"\n")}
			addrs, use, err = p.addresses(ctx, key, id, result)
		}
		dns += time.Since(start)
		result.Phases[check.DNS] = check.Ms(dns)
		if logger != nil {
			logger.Debug("dns.complete", "dns_us", dns.Microseconds(), "addresses", addrs, "result", outcome(err))
		}
		if err != nil {
			return nil, err
		}
		start = time.Now()
		dialCtx, cancel := ctx, context.CancelFunc(func() {})
		if end, ok := ctx.Deadline(); ok && use.hit && attempt == 0 {
			dialCtx, cancel = context.WithTimeout(ctx, time.Until(end)/2)
		}
		conn, err := p.dial(dialCtx, addrs, port)
		cancel()
		tcp += time.Since(start)
		result.Phases[check.TCP] = check.Ms(tcp)
		if err == nil {
			return conn, nil
		}
		if use.entry != nil {
			p.Cache.drop(use)
		}
		if !use.hit || attempt != 0 || ctx.Err() != nil {
			return nil, failure(check.CodeConnect)
		}
		if logger != nil {
			logger.Debug("dns.retry", "reason", "cached connection failed")
		}
	}
}

func (p *Prober) allowed(ips []netip.Addr) ([]netip.Addr, error) {
	addrs := slices.Clone(ips)
	for i, a := range addrs {
		if !p.Policy.Permit(a) {
			return nil, failure(check.CodeBlocked)
		}
		addrs[i] = a.Unmap()
	}
	return addrs, nil
}

// dial tries each address in turn, so one unreachable address (often IPv6 in a
// container) does not look like an outage.
func (p *Prober) dial(ctx context.Context, addrs []netip.Addr, port string) (net.Conn, error) {
	d := p.Dial
	if d == nil {
		d = (&net.Dialer{}).DialContext
	}
	var last error
	for i, a := range addrs {
		c, cancel := ctx, context.CancelFunc(func() {})
		if end, ok := ctx.Deadline(); ok && i < len(addrs)-1 {
			c, cancel = context.WithTimeout(ctx, time.Until(end)/3)
		}
		addr := net.JoinHostPort(a.String(), port)
		start := time.Now()
		conn, err := d(c, "tcp", addr)
		cancel()
		if logger := debugLog(ctx); logger != nil {
			logger.Debug("tcp", "address", addr, "tcp_us", time.Since(start).Microseconds(), "result", outcome(err))
		}
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, last
}

// tlsConfig records the certificate and then verifies it, inside the
// handshake. A bad certificate therefore stops the check before any request.
func (p *Prober) tlsConfig(host string, out **Cert, verify *time.Duration) *tls.Config {
	return &tls.Config{
		ServerName:         host,
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: true, // VerifyConnection does the full verification
		VerifyConnection: func(cs tls.ConnectionState) error {
			start := time.Now()
			defer func() { *verify = time.Since(start) }()
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no certificate")
			}
			leaf := cs.PeerCertificates[0]
			c := describe(leaf)
			c.Protocol, c.Cipher = tls.VersionName(cs.Version), tls.CipherSuiteName(cs.CipherSuite)
			*out = c
			opts := x509.VerifyOptions{Roots: p.Roots, DNSName: host, Intermediates: x509.NewCertPool()}
			for _, i := range cs.PeerCertificates[1:] {
				opts.Intermediates.AddCert(i)
			}
			if _, err := leaf.Verify(opts); err != nil {
				c.Error = certError(err)
				return err
			}
			return nil
		},
	}
}

func describe(c *x509.Certificate) *Cert {
	d := &Cert{NotBefore: c.NotBefore, NotAfter: c.NotAfter, Subject: clip(c.Subject.String(), 500), Issuer: clip(c.Issuer.String(), 500),
		Serial: clip(c.SerialNumber.Text(16), 100), Fingerprint: sha256.Sum256(c.Raw)}
	for _, n := range c.DNSNames {
		d.SANs = append(d.SANs, n)
	}
	for _, ip := range c.IPAddresses {
		d.SANs = append(d.SANs, ip.String())
	}
	if len(d.SANs) > 100 {
		d.SANs = append(d.SANs[:100], "...")
	}
	return d
}

func clip(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "") + "..."
	}
	return s
}

func certError(err error) string {
	var inv x509.CertificateInvalidError
	var name x509.HostnameError
	var auth x509.UnknownAuthorityError
	switch {
	case errors.As(err, &inv) && inv.Reason == x509.Expired:
		return "Expired or not yet valid"
	case errors.As(err, &name):
		return "Issued for a different name"
	case errors.As(err, &auth):
		return "Issuer is not trusted"
	}
	return "Not valid"
}
