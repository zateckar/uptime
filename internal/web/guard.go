package web

import (
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// clientIP returns the address of the person connecting. X-Forwarded-For is
// read from the right, and only as far as trusted proxies wrote it: anything
// further left may be made up.
func (s *Server) clientIP(r *http.Request) netip.Addr {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	ip := peer.Addr().Unmap().WithZone("")
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	if !s.trusted(ip) {
		if hops[0] != "" {
			s.warnProxy.Do(func() {
				log.Printf("requests from %s name another client, but this proxy is not trusted. If it is yours, set MONITOR_TRUSTED_PROXIES; until then everyone behind it shares one sign-in limit", ip)
			})
		}
		return ip
	}
	for i := len(hops) - 1; i >= 0 && s.trusted(ip); i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		ip = a.Unmap().WithZone("")
	}
	return ip
}

func (s *Server) trusted(a netip.Addr) bool {
	for _, p := range s.Cfg.Proxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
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
