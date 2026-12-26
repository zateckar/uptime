// Package probe runs one HTTP check and measures each phase.
package probe

import "net/netip"

// Policy decides which addresses may be contacted. Without Allow, only public
// addresses are permitted.
type Policy struct{ Allow []netip.Prefix }

func prefixes(ss ...string) (out []netip.Prefix) {
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return
}

var (
	// Cloud metadata services hand out credentials. They are never permitted.
	metadata = prefixes("169.254.169.254/32", "169.254.170.2/32", "169.254.170.23/32", "100.100.100.200/32", "168.63.129.16/32",
		"fd00:ec2::254/128", "fd00:ec2::23/128", "fd20:ce::254/128")

	special = prefixes(
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
		"192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/96", "::ffff:0:0:0/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8")

	nat64 = netip.MustParsePrefix("64:ff9b::/96")
)

func in(a netip.Addr, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (p Policy) Permit(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if !a.IsValid() {
		return false
	}
	if nat64.Contains(a) { // judge the IPv4 address behind the gateway
		b := a.As16()
		return p.Permit(netip.AddrFrom4([4]byte(b[12:])))
	}
	if in(a, metadata) {
		return false
	}
	return in(a, p.Allow) || !in(a, special)
}
