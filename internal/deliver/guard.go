package deliver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// ErrBlockedAddress means a webhook URL points at an address ghook will not call.
var ErrBlockedAddress = errors.New("webhook address is private, loopback or link-local")

// blockedPrefixes are ranges a public webhook never lives in: loopback,
// RFC 1918, carrier-grade NAT, link-local (cloud metadata lives here),
// unique-local IPv6, documentation, benchmarking, multicast and reserved space.
var blockedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "100::/64", "2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// BlockedIP reports whether a webhook must not be sent to ip. IPv4 addresses
// embedded in IPv6 (mapped, NAT64, 6to4) are checked as IPv4.
func BlockedIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if ip.Is6() {
		b := ip.As16()
		switch {
		case b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b: // 64:ff9b::/96 and /48
			return BlockedIP(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
		case b[0] == 0x20 && b[1] == 0x02: // 2002::/16 6to4
			return BlockedIP(netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}))
		}
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// LookupIP resolves a host name for CheckURL. Tests replace it.
var LookupIP = net.DefaultResolver.LookupNetIP

// Allow is the operator's list of internal webhook hosts, from
// GHOOK_ALLOWED_TARGETS: host names, IP addresses and CIDR ranges, comma
// or space separated. An entry lets a target use that host over http or
// https even when it is private, loopback or link-local. Empty allows nothing.
type Allow struct {
	hosts    map[string]bool
	prefixes []netip.Prefix
}

// ParseAllow reads an allowlist. Unknown entries are returned so the caller can warn.
func ParseAllow(s string) (Allow, []string) {
	a := Allow{hosts: map[string]bool{}}
	var bad []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == ';' }) {
		f = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(f)), ".")
		if f == "" {
			continue
		}
		if p, err := netip.ParsePrefix(f); err == nil {
			a.prefixes = append(a.prefixes, p.Masked())
			continue
		}
		if ip, err := netip.ParseAddr(strings.Trim(f, "[]")); err == nil {
			ip = ip.Unmap()
			a.prefixes = append(a.prefixes, netip.PrefixFrom(ip, ip.BitLen()))
			continue
		}
		if strings.ContainsAny(f, "/:@") {
			bad = append(bad, f)
			continue
		}
		a.hosts[f] = true
	}
	return a, bad
}

// Empty reports whether nothing is allowed.
func (a Allow) Empty() bool { return len(a.hosts) == 0 && len(a.prefixes) == 0 }

// Host reports whether a host name or IP literal is on the list.
func (a Allow) Host(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if a.hosts[host] {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return a.IP(ip)
	}
	return false
}

// IP reports whether ip is inside an allowed address or range.
func (a Allow) IP(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range a.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// CheckURL validates a webhook URL before it is saved. Public targets must
// use https. A host or address on the allowlist may be internal and may use http.
// A host name is resolved; a name that points at a blocked address is refused.
// The same rule is enforced again at dial time, so a later DNS change cannot get past it.
func CheckURL(ctx context.Context, raw string, allow Allow) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return errors.New("Enter a full webhook URL, starting with https://.")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	listed := allow.Host(host)
	switch u.Scheme {
	case "https":
	case "http":
		if !listed {
			return errors.New("The webhook URL must start with https://.")
		}
	default:
		return errors.New("The webhook URL must start with https://.")
	}
	if u.User != nil {
		return errors.New("Put credentials in the secret field, not in the URL.")
	}
	if listed {
		return nil
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if BlockedIP(ip) {
			return errors.New("That address is private or local. Use a public webhook URL.")
		}
		return nil
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".lan") || !strings.Contains(host, ".") {
		return errors.New("That host is private or local. Use a public webhook URL.")
	}
	rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err := LookupIP(rctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		// An unresolvable name fails at delivery; the dial guard still applies.
		return nil
	}
	for _, a := range addrs {
		if BlockedIP(a) && !allow.IP(a) {
			return errors.New("That host resolves to a private or local address. Use a public webhook URL.")
		}
	}
	return nil
}

// guardControl runs after DNS resolution and before connect, so it sees the
// address actually dialed. That covers DNS rebinding.
func guardControl(allow Allow) func(string, string, syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return fmt.Errorf("%w: %s", ErrBlockedAddress, host)
		}
		if BlockedIP(ip) && !allow.IP(ip) {
			return fmt.Errorf("%w: %s", ErrBlockedAddress, ip)
		}
		return nil
	}
}

// NewClient is the HTTP client for webhooks. It refuses non-public addresses
// at dial time unless the host name or the dialed address is on the allowlist,
// and ignores proxy variables so the check cannot be bypassed through a proxy.
// Redirects are not followed.
func NewClient(allow Allow) *http.Client {
	guarded := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: guardControl(allow)}
	open := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err == nil && allow.hosts[strings.TrimSuffix(strings.ToLower(host), ".")] {
			return open.DialContext(ctx, network, addr)
		}
		return guarded.DialContext(ctx, network, addr)
	}
	return &http.Client{
		Timeout:   20 * time.Second,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
