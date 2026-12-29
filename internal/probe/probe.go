package probe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"monitor/internal/check"
	"monitor/internal/monitors"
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
	SkipAAAA string
	check.Check
	Cert *Cert // of the monitored address itself, nil if none was seen
}

type Prober struct {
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
	for hop := 0; ; hop++ {
		start := time.Now()
		res.Phases = [check.Phases]uint16{check.Redirects: check.Ms(before)}
		resp, body, cert, err := p.hop(ctx, u, method, headers, payload, res)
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
func (p *Prober) hop(ctx context.Context, u *url.URL, method string, headers []monitors.Header, payload string, result *Result) (*http.Response, []byte, *Cert, error) {
	t := time.Now()
	ph := &result.Phases
	addrs, err := p.resolve(ctx, u.Hostname(), result)
	ph[check.DNS] = check.Ms(time.Since(t))
	if err != nil {
		return nil, nil, nil, err
	}

	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	t = time.Now()
	conn, err := p.dial(ctx, addrs, port)
	ph[check.TCP] = check.Ms(time.Since(t))
	if err != nil {
		return nil, nil, nil, failure(check.CodeConnect)
	}
	defer conn.Close()

	var cert *Cert
	if u.Scheme == "https" {
		t = time.Now()
		tc := tls.Client(conn, p.tlsConfig(u.Hostname(), &cert))
		err = tc.HandshakeContext(ctx)
		ph[check.TLS] = check.Ms(time.Since(t))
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
	ph[check.TTFB] = check.Ms(first.Sub(sent))
	mu.Unlock()
	if err != nil {
		return nil, nil, cert, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	ph[check.Download] = check.Ms(time.Since(first))
	return resp, body, cert, err
}

func (p *Prober) resolve(ctx context.Context, host string, result *Result) ([]netip.Addr, error) {
	var addrs []netip.Addr
	if a, parseErr := netip.ParseAddr(host); parseErr == nil {
		addrs = []netip.Addr{a}
	} else {
		var err error
		if p.Lookup != nil {
			addrs, err = p.Lookup(ctx, host)
		} else {
			addrs = p.lookup(ctx, host, result)
		}
		if err != nil || len(addrs) == 0 {
			return nil, failure(check.CodeDNS)
		}
	}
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
		conn, err := d(c, "tcp", net.JoinHostPort(a.String(), port))
		cancel()
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, last
}

// tlsConfig records the certificate and then verifies it, inside the
// handshake. A bad certificate therefore stops the check before any request.
func (p *Prober) tlsConfig(host string, out **Cert) *tls.Config {
	return &tls.Config{
		ServerName:         host,
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: true, // VerifyConnection does the full verification
		VerifyConnection: func(cs tls.ConnectionState) error {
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
