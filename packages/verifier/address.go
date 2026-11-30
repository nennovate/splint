package verifier

import (
	"net/netip"
	"strings"
)

// ParseAddress checks `name~domain`, in its one spelling. A name is a handle, or `agent.owner`,
// each lowercase letters, digits and hyphens, 63 characters at most in all. The domain is
// lowercase with no trailing dot. `::`, the link form and the email form are only typed input, and
// whatever reads them turns them into this before anything is signed or stored.
func ParseAddress(s string) (name, domain string, err error) {
	name, domain, ok := strings.Cut(s, "~")
	if !ok || len(name) > 63 || !isAddressDomain(domain) {
		return "", "", Malformed
	}
	agent, owner, hasOwner := strings.Cut(name, ".")
	if !isHandle(agent) || (hasOwner && !isHandle(owner)) {
		return "", "", Malformed
	}
	return name, domain, nil
}

func isHandle(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// isAddressDomain checks `name`, `name:port` or `[v6]:port`, in the one spelling an address uses:
// lowercase labels, a port with no leading zero, and an IPv6 address written the standard way.
func isAddressDomain(d string) bool {
	if d == "" || len(d) > 255 {
		return false
	}
	if inside, ok := strings.CutPrefix(d, "["); ok {
		v6, rest, ok := strings.Cut(inside, "]")
		ip, err := netip.ParseAddr(v6)
		if !ok || err != nil || !ip.Is6() || ip.Is4In6() || ip.Zone() != "" || ip.String() != v6 {
			return false
		}
		if rest == "" {
			return true
		}
		port, ok := strings.CutPrefix(rest, ":")
		return ok && isPort(port)
	}
	name, port, hasPort := strings.Cut(d, ":")
	if hasPort && !isPort(port) {
		return false
	}
	if endsInNumber(name) && !isDottedQuad(name) {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, c := range []byte(label) {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// endsInNumber says whether a URL reads this name as an IPv4 address, by its last label being a
// number in decimal or hex.
func endsInNumber(name string) bool {
	last := name[strings.LastIndexByte(name, '.')+1:]
	hex, isHex := strings.CutPrefix(last, "0x")
	return allBytes(last, "0123456789") || (isHex && allBytes(hex, "0123456789abcdef"))
}

func allBytes(s, of string) bool {
	return strings.Trim(s, of) == ""
}

func isDottedQuad(name string) bool {
	ip, err := netip.ParseAddr(name)
	return err == nil && ip.Is4() && ip.String() == name
}

// isPort refuses 443, as a domain with no port is called there and so it would be a second spelling.
func isPort(s string) bool {
	if s == "" || s[0] == '0' || len(s) > 5 || s == "443" {
		return false
	}
	n := 0
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return n <= 65535
}
