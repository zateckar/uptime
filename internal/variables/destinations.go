package variables

import (
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
)

type rules struct {
	hosts, paths    []string
	slack, telegram bool
}

var domain = regexp.MustCompile("^(?:[*][.])?[a-z0-9-]+(?:[.][a-z0-9-]+)*(?::[0-9]+)?$")

func parseRules(raw string) (rules, error) {
	var r rules
	for _, part := range strings.FieldsFunc(raw, func(c rune) bool { return c == ',' || c == '\n' }) {
		text := strings.TrimSpace(part)
		if text == "" {
			continue
		}
		switch strings.ToLower(text) {
		case "slack":
			r.slack = true
			continue
		case "telegram":
			r.telegram = true
			continue
		}
		if strings.HasPrefix(text, "/") || strings.HasPrefix(text, "*") && !strings.HasPrefix(text, "*.") {
			if !strings.Contains(text, "/") || strings.ContainsAny(text, "?#\\") {
				return r, Problem("Use a path such as *realms/standard/.well-known*.")
			}
			r.paths = append(r.paths, text)
			continue
		}
		host := strings.ToLower(strings.TrimPrefix(text, "https://"))
		host = strings.TrimSuffix(host, "/")
		if !domain.MatchString(host) {
			return r, Problem("Enter a host such as *.example.com, a path on a separate line, Slack or Telegram.")
		}
		if h, p, found := strings.Cut(host, ":"); found {
			port, err := strconv.Atoi(p)
			if err != nil || port < 1 || port > 65535 {
				return r, Problem("Choose a port from 1 to 65535.")
			}
			if port == 443 {
				host = h
			}
		}
		r.hosts = append(r.hosts, host)
	}
	return r, nil
}
func glob(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return s == pattern
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(s, part)
		if i < 0 {
			return false
		}
		s = s[i+len(part):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}
func authority(u *url.URL) string {
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if port := u.Port(); port != "" && port != "443" {
		host += ":" + port
	}
	return host
}
func (r rules) allows(u *url.URL, service string) bool {
	if service != "" {
		return service == "Slack" && r.slack || service == "Telegram" && r.telegram
	}
	if u == nil || u.Scheme != "https" || u.User != nil {
		return false
	}
	host := authority(u)
	allowed := false
	for _, pattern := range r.hosts {
		if pattern == host || strings.HasPrefix(pattern, "*.") && strings.HasSuffix(host, pattern[1:]) && len(host) > len(pattern)-1 {
			allowed = true
			break
		}
	}
	if !allowed || len(r.paths) == 0 {
		return allowed
	}
	p := u.Path
	if strings.ContainsAny(p, "%\\\x00") || strings.Contains(strings.ToLower(u.EscapedPath()), "%2f") || strings.Contains(p, "//") {
		return false
	}
	if path.Clean(p) != strings.TrimSuffix(p, "/") && p != "/" {
		return false
	}
	for _, pattern := range r.paths {
		if glob(pattern, p) {
			return true
		}
	}
	return false
}

// Authorize checks each secret independently. A path alone never authorizes
// an arbitrary host. An owner may bind the first destination while saving.
func (s *Set) Authorize(u *url.URL, service string, owner bool) error {
	for name, v := range s.Used {
		if !v.Secret {
			continue
		}
		r, err := parseRules(v.Rules)
		if err != nil {
			return err
		}
		if len(r.hosts) == 0 && !r.slack && !r.telegram {
			if !owner {
				return Problem("Ask an owner to approve the first destination for " + name + ".")
			}
			target := service
			if service == "" {
				target = authority(u)
			} else if len(r.paths) > 0 {
				return Problem("A path rule requires a monitor.")
			}
			v.Rules = strings.TrimSpace(v.Rules + "\n" + target)
			r, err = parseRules(v.Rules)
			if err != nil {
				return err
			}
			if _, err = s.Tx.Exec("UPDATE variables SET rules=? WHERE workspace_id=? AND id=?", v.Rules, v.Workspace, v.ID); err != nil {
				return err
			}
			s.Used[name] = v
		}
		if !r.allows(u, service) {
			return Problem("Destination not allowed for " + name + ". Check the secret’s HTTPS host, path or service.")
		}
	}
	return nil
}
func Allowed(raw string, u *url.URL) bool {
	r, err := parseRules(raw)
	return err == nil && r.allows(u, "")
}
