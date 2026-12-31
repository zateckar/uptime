package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type debugKey struct{}

// Measure the wait for the first TLS record, including the ClientHello.
type tlsTimingConn struct {
	net.Conn
	start time.Time
	first time.Duration
}

func (c *tlsTimingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 && c.first == 0 {
		c.first = time.Since(c.start)
	}
	return n, err
}

func debugLog(ctx context.Context) *slog.Logger {
	l, _ := ctx.Value(debugKey{}).(*slog.Logger)
	return l
}

// Network errors can include URLs, headers or raw peer data. Only report
// known categories and types, never the underlying error text.
func outcome(err error) string {
	var f failure
	var dns *net.DNSError
	var network net.Error
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &network) && network.Timeout():
		return "timeout"
	case errors.As(err, &f):
		return f.Error()
	case errors.As(err, &dns) && dns.IsNotFound:
		return "no_answer"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "truncated"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection_refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection_reset"
	case errors.Is(err, syscall.ENETUNREACH):
		return "network_unreachable"
	default:
		return fmt.Sprintf("%T", err)
	}
}

// Include the representations used by URL and JSON template expansion.
// Longest first avoids leaking suffixes when two credentials share a prefix.
type redact func(string) string

func redactor(values []string) redact {
	if len(values) == 0 {
		return func(s string) string { return s }
	}
	var forms []string
	for _, v := range values {
		if v == "" {
			continue
		}
		b, _ := json.Marshal(v)
		forms = append(forms, v, url.QueryEscape(v), url.PathEscape(v), string(b[1:len(b)-1]))
	}
	slices.SortFunc(forms, func(a, b string) int { return len(b) - len(a) })
	var pairs []string
	for _, v := range forms {
		pairs = append(pairs, v, "[REDACTED]")
	}
	return strings.NewReplacer(pairs...).Replace
}

func (hide redact) headers(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, values := range h {
		key := hide(k)
		for _, v := range values {
			out[key] = append(out[key], hide(v))
		}
	}
	return out
}

func logResponse(l *slog.Logger, r *http.Response, body []byte, err error, elapsed time.Duration, hide redact) {
	size := len(body)
	l = l.With("hop_us", elapsed.Microseconds(), "result", outcome(err))
	if r == nil {
		l.Debug("request.failed")
		return
	}
	if age, err := strconv.ParseUint(hide(r.Header.Get("Age")), 10, 64); err == nil {
		l = l.With("age_s", age)
	}
	for _, name := range []string{"X-Cache", "CF-Cache-Status"} {
		if value := strings.ToUpper(hide(r.Header.Get(name))); value != "" {
			switch value {
			case "HIT", "MISS", "BYPASS", "DYNAMIC", "EXPIRED", "STALE", "REVALIDATED":
				l = l.With(name, value)
			}
		}
	}
	media, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
	media = strings.ToLower(strings.TrimSpace(media))
	l.Debug("response", "headers", hide.headers(r.Header), "body", hide(string(body)), "status", r.StatusCode, "protocol", r.Proto, "redirect", location(r) != "",
		"json", media == "application/json" || strings.HasSuffix(media, "+json"),
		"content_length", r.ContentLength, "body_bytes", size, "read_limit_reached", size == maxBody, "decompressed", r.Uncompressed)
}
