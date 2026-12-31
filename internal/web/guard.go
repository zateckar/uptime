package web

import (
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"unicode/utf8"

	"monitor/internal/auth"
)

var errProxyIdentity = errors.New("Invalid proxy identity headers.")

// When enabled, the deployment must restrict access to the authentication proxy.
func (s *Server) proxyUser(r *http.Request) (auth.User, error) {
	var fields [3]string
	for i, key := range []string{"X-Forwarded-User", "X-Forwarded-Email", "X-Forwarded-Preferred-Username"} {
		values := r.Header.Values(key)
		if len(values) == 0 {
			continue
		}
		v := strings.TrimSpace(values[0])
		if len(values) != 1 || len(v) > 1024 || !utf8.ValidString(v) || strings.ContainsAny(v, ",\r\n\t") {
			return auth.User{}, errProxyIdentity
		}
		fields[i] = v
	}
	if fields[0] == "" {
		return auth.User{}, nil
	}
	return s.Auth.ProxyUser(r.Context(), fields[0], fields[1], fields[2])
}

// Only the last address is supplied by the immediate proxy. Earlier entries
// can come from the client.
func (s *Server) clientIP(r *http.Request) netip.Addr {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	if values := r.Header.Values("X-Forwarded-For"); s.Cfg.UseForwardedFor && len(values) > 0 {
		last := values[len(values)-1]
		if ip, err := netip.ParseAddr(strings.TrimSpace(last[strings.LastIndexByte(last, ',')+1:])); err == nil {
			return ip.Unmap().WithZone("")
		}
	}
	return peer.Addr().Unmap().WithZone("")
}

// client names the person connecting for limits. One person can easily get a
// whole /48 of IPv6 addresses.
func (s *Server) client(r *http.Request) string {
	a := s.clientIP(r)
	if a.Is6() {
		if p, err := a.Prefix(48); err == nil {
			return p.String()
		}
	}
	return a.String()
}

// anonymous limits pages that do work for people who are not signed in.
func (s *Server) anonymous(h handler) handler {
	return func(w http.ResponseWriter, r *http.Request, u ctxUser) error {
		if u.ID == 0 && !s.Auth.AllowAnonymous(s.client(r)) {
			log.Printf("too many requests from %s", s.clientIP(r))
			w.Header().Set("Retry-After", "900")
			s.message(w, r, u, http.StatusTooManyRequests, "Too many requests", "Wait 15 minutes and try again.")
			return nil
		}
		return h(w, r, u)
	}
}

// local reports whether a request was made on this machine and not passed on
// by a proxy. Only the health check of the container is.
func local(r *http.Request) bool {
	p, err := netip.ParseAddrPort(r.RemoteAddr)
	return err == nil && p.Addr().Unmap().IsLoopback() && len(r.Header.Values("X-Forwarded-For")) == 0
}

// rightHost reports whether a request was meant for this app. Scanners that
// only know the IP address, and pages that point their own name here, are not.
func (s *Server) rightHost(r *http.Request) bool {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.EqualFold(strings.Trim(host, "[]"), s.Cfg.URL.Hostname())
}

func secure(h http.Header) {
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY") // for browsers without frame-ancestors
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=(), payment=(), usb=()")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	h.Set("Cache-Control", "no-store")
}
