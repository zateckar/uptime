package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type debugKey struct{}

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

func logResponse(l *slog.Logger, r *http.Response, size int, err error, elapsed time.Duration) {
	l = l.With("hop_us", elapsed.Microseconds(), "result", outcome(err))
	if r == nil {
		l.Debug("request.failed")
		return
	}
	if age, err := strconv.ParseUint(r.Header.Get("Age"), 10, 64); err == nil {
		l = l.With("age_s", age)
	}
	for _, name := range []string{"X-Cache", "CF-Cache-Status"} {
		if value := strings.ToUpper(r.Header.Get(name)); value != "" {
			switch value {
			case "HIT", "MISS", "BYPASS", "DYNAMIC", "EXPIRED", "STALE", "REVALIDATED":
				l = l.With(name, value)
			}
		}
	}
	media, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
	media = strings.ToLower(strings.TrimSpace(media))
	l.Debug("response", "status", r.StatusCode, "protocol", r.Proto, "redirect", location(r) != "",
		"json", media == "application/json" || strings.HasSuffix(media, "+json"),
		"content_length", r.ContentLength, "body_bytes", size, "read_limit_reached", size == maxBody, "decompressed", r.Uncompressed)
}
