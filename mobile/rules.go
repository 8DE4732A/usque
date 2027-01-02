package mobile

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type ruleAction uint8

const (
	routeWarp ruleAction = iota
	routeDirect
)

type routingRule struct {
	kind, domain string
	prefix       netip.Prefix
	noResolve    bool
	action       ruleAction
	site         *geoDomainSet
	geoIP        *geoIPSet
}

const maxRules = 4096
const maxFakeHosts = 65536

var errFakePoolFull = errors.New("fake IP pool is full")
var errUnknownFake = errors.New("unknown fake IP; reconnect DNS and retry")

const fakeTTL = 30

var fakeV4 = netip.MustParsePrefix("198.18.0.0/15")
var fakeV6 = netip.MustParsePrefix("fd66:7573:7175:6500::/96")
var fakeAddresses = struct {
	sync.Mutex
	byHost map[string]uint32
	byID   map[uint32]string
}{byHost: make(map[string]uint32), byID: make(map[uint32]string)}

func normalizedDomain(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}
func validRuleDomain(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
				return false
			}
		}
	}
	return true
}
func parseRoutingRules(text string) ([]routingRule, error) {
	if len(text) > 256*1024 {
		return nil, errors.New("rule text too large")
	}
	var result []routingRule
	matchedAll := false
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fail := func(message string) ([]routingRule, error) { return nil, fmt.Errorf("rule line %d: %s", i+1, message) }
		if matchedAll {
			return fail("MATCH must be the last rule")
		}
		if len(result) >= maxRules {
			return fail("too many rules")
		}
		parts := strings.Split(line, ",")
		for j := range parts {
			parts[j] = strings.TrimSpace(parts[j])
		}
		// Also accept geosite:cn,DIRECT and geoip:us,WARP.
		if k, v, ok := strings.Cut(parts[0], ":"); ok && (strings.EqualFold(k, "geosite") || strings.EqualFold(k, "geoip")) {
			parts = append([]string{k, v}, parts[1:]...)
		}
		r := routingRule{kind: strings.ToUpper(parts[0])}
		var action string
		switch r.kind {
		case "MATCH":
			if len(parts) != 2 {
				return fail("expected MATCH,WARP or MATCH,DIRECT")
			}
			action = parts[1]
			matchedAll = true
		case "DOMAIN", "DOMAIN-SUFFIX":
			if len(parts) != 3 {
				return fail("expected domain rule with target")
			}
			r.domain = normalizedDomain(parts[1])
			if !validRuleDomain(r.domain) {
				return fail("invalid domain (use ASCII/punycode)")
			}
			action = parts[2]
		case "GEOSITE", "GEOIP":
			if len(parts) < 3 || len(parts) > 4 || (r.kind == "GEOSITE" && len(parts) != 3) {
				return fail("expected GEOSITE,group,target or GEOIP,group,target[,no-resolve]")
			}
			r.domain = strings.ToLower(strings.TrimSpace(parts[1]))
			code, attr, hasAttr := strings.Cut(r.domain, "@")
			if !validGeoCode(code) || (hasAttr && (r.kind != "GEOSITE" || !validGeoCode(attr) || strings.Contains(attr, "@"))) {
				return fail("invalid geodata group or attribute")
			}
			action = parts[2]
			if len(parts) == 4 {
				if !strings.EqualFold(parts[3], "no-resolve") {
					return fail("unsupported GEOIP option")
				}
				r.noResolve = true
			}
		case "IP-CIDR", "IP-CIDR6":
			if len(parts) != 3 && len(parts) != 4 {
				return fail("expected CIDR,target[,no-resolve]")
			}
			p, err := netip.ParsePrefix(parts[1])
			if err != nil || p.Addr().Is4() != (r.kind == "IP-CIDR") {
				return fail("invalid CIDR family")
			}
			r.prefix = p.Masked()
			action = parts[2]
			if len(parts) == 4 {
				if !strings.EqualFold(parts[3], "no-resolve") {
					return fail("unsupported CIDR option")
				}
				r.noResolve = true
			}
		default:
			return fail("unsupported rule type")
		}
		switch strings.ToUpper(action) {
		case "DIRECT":
			r.action = routeDirect
		case "WARP", "PROXY":
			r.action = routeWarp
		default:
			return fail("target must be DIRECT or WARP")
		}
		result = append(result, r)
	}
	return result, nil
}

// ValidateRoutingRules lets Android validate a rule list without starting a VPN.
func ValidateRoutingRules(text string) error { _, err := compileRoutingRules(text, "", ""); return err }
func domainMatches(r routingRule, host string) bool {
	return r.kind == "GEOSITE" && r.site.matches(host) || r.kind == "DOMAIN" && host == r.domain || r.kind == "DOMAIN-SUFFIX" && (host == r.domain || strings.HasSuffix(host, "."+r.domain))
}
func isFakeAddress(a netip.Addr) bool { return fakeV4.Contains(a.Unmap()) || fakeV6.Contains(a) }
func fakeID(a netip.Addr) (uint32, bool) {
	a = a.Unmap()
	if fakeV4.Contains(a) {
		b := a.As4()
		return binary.BigEndian.Uint32(b[:]) - 0xc6120000, true
	}
	if fakeV6.Contains(a) {
		b := a.As16()
		return binary.BigEndian.Uint32(b[12:]), true
	}
	return 0, false
}
func fakeHost(a netip.Addr) (string, bool) {
	id, ok := fakeID(a)
	if !ok {
		return "", false
	}
	fakeAddresses.Lock()
	defer fakeAddresses.Unlock()
	host, ok := fakeAddresses.byID[id]
	return host, ok
}
func allocateFake(host string, v6 bool) (netip.Addr, error) {
	fakeAddresses.Lock()
	defer fakeAddresses.Unlock()
	id, ok := fakeAddresses.byHost[host]
	if !ok {
		if len(fakeAddresses.byHost) >= maxFakeHosts {
			return netip.Addr{}, errFakePoolFull
		}
		// Never recycle assignments in this process; a stale application DNS cache
		// must not cause a different domain to inherit an old virtual address.
		for {
			var random [4]byte
			if _, err := rand.Read(random[:]); err != nil {
				return netip.Addr{}, err
			}
			id = 1 + binary.BigEndian.Uint32(random[:])%131070
			if id < 16 || id&255 == 0 || id&255 == 255 {
				continue
			}
			if _, used := fakeAddresses.byID[id]; !used {
				break
			}
		}
		fakeAddresses.byHost[host] = id
		fakeAddresses.byID[id] = host
	}
	if v6 {
		b := fakeV6.Addr().As16()
		binary.BigEndian.PutUint32(b[12:], id)
		return netip.AddrFrom16(b), nil
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], 0xc6120000+id)
	return netip.AddrFrom4(b), nil
}

type ruleRouter struct {
	rules     []routingRule
	dns       []netip.Addr
	directDNS []netip.Addr
	tun       *netstack.Net
	local     []netip.Addr
	upstream  string
	// Per-session counters; never export domain names or payloads.
	direct, warp, dnsCount                                  atomic.Int64
	failedDNS, failedConnect, unsupportedUDP, poolExhausted atomic.Int64
	// Test seams represent the two real outbounds.
	directDial func(context.Context, string, string) (net.Conn, error)
	warpDial   func(context.Context, string) (net.Conn, error)
	cacheMu    sync.Mutex
	cache      map[resolutionKey]resolutionEntry
}

type resolutionKey struct {
	route  ruleAction
	host   string
	family int
}
type resolutionEntry struct {
	ip    netip.Addr
	until time.Time
}

func newRuleRouter(text string, protector SocketProtector, dns, directDNS, local []netip.Addr, tun *netstack.Net, upstream string) (*ruleRouter, error) {
	rules, err := compileRoutingRules(text, "", "")
	if err != nil {
		return nil, err
	}
	return newRuleRouterFromRules(rules, protector, dns, directDNS, local, tun, upstream)
}
func newRuleRouterFromRules(rules []routingRule, protector SocketProtector, dns, directDNS, local []netip.Addr, tun *netstack.Net, upstream string) (*ruleRouter, error) {
	if protector == nil {
		return nil, errors.New("rule mode requires Android socket protection")
	}
	if len(dns) == 0 {
		return nil, errors.New("rule mode requires numeric DNS servers")
	}
	if upstream != "" {
		if _, err := buildHostConnectReq(upstream); err != nil {
			return nil, err
		}
	}
	if len(directDNS) == 0 {
		directDNS = dns
	}
	r := &ruleRouter{rules: rules, dns: dns, directDNS: directDNS, local: local, tun: tun, upstream: upstream, cache: make(map[resolutionKey]resolutionEntry)}
	d := &net.Dialer{Timeout: 5 * time.Second, Control: func(network, address string, raw syscall.RawConn) error {
		protected := false
		if err := raw.Control(func(fd uintptr) { protected = protector.Protect(int(fd)) }); err != nil {
			return err
		}
		if !protected {
			return errors.New("DIRECT socket protection rejected")
		}
		return nil
	}}
	r.directDial = d.DialContext
	r.warpDial = r.dialWarp
	return r, nil
}
func (r *ruleRouter) dialWarp(ctx context.Context, address string) (net.Conn, error) {
	if r.upstream == "" {
		return r.tun.DialContext(ctx, "tcp", address)
	}
	conn, err := r.tun.DialContext(ctx, "tcp", r.upstream)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	req, err := buildHostConnectReq(address)
	if err == nil {
		err = socks5ConnectRequest(conn, req)
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

type routeTarget struct {
	host     string
	ip       netip.Addr
	original netip.Addr
	family   int
	port     uint16
}

func newRouteTarget(host string, port uint16) (routeTarget, error) {
	t := routeTarget{port: port}
	if port == 0 {
		return t, errors.New("invalid target port")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		t.original = ip
		if ip.Is4() {
			t.family = 4
		} else {
			t.family = 6
		}
		if isFakeAddress(ip) {
			h, ok := fakeHost(ip)
			if !ok {
				return t, errUnknownFake
			}
			t.host = h
		} else {
			t.ip = ip
		}
	} else {
		t.host = normalizedDomain(host)
		if !validRuleDomain(t.host) {
			return t, errors.New("invalid destination host")
		}
	}
	return t, nil
}

// IP rules over a DNS name resolve through WARP first unless no-resolve is
// specified. If a CIDR matches, the exact matching address is retained. A failed required lookup
// cannot safely fall through to a less restrictive route. Once an IP was evaluated,
// retain it even if a later rule selects the egress; re-resolving on a different
// DNS route could bypass an earlier IP-based policy.
func (r *ruleRouter) decide(ctx context.Context, t routeTarget) (ruleAction, netip.Addr, error) {
	lookupDone := false
	candidate := t.ip
	for _, rule := range r.rules {
		switch rule.kind {
		case "MATCH":
			return rule.action, candidate, nil
		case "DOMAIN", "DOMAIN-SUFFIX", "GEOSITE":
			if t.host != "" && domainMatches(rule, t.host) {
				return rule.action, candidate, nil
			}
		case "IP-CIDR", "IP-CIDR6", "GEOIP":
			if !candidate.IsValid() && t.host != "" && !lookupDone && !rule.noResolve {
				lookupDone = true
				var err error
				candidate, err = r.resolve(ctx, routeWarp, t.host, t.family)
				if err != nil {
					// Do not fall through to DIRECT if an earlier IP rule
					// could require WARP but cannot be evaluated.
					return routeWarp, netip.Addr{}, fmt.Errorf("IP rule DNS lookup failed: %w", err)
				}
			}
			if t.host != "" && rule.noResolve {
				continue
			}
			if candidate.IsValid() && (rule.prefix.Contains(candidate) || rule.geoIP.matches(candidate)) {
				return rule.action, candidate, nil
			}
		}
	}
	return routeWarp, candidate, nil
}

// Non-address DNS queries cannot determine the final IP rule without
// another lookup. If an earlier resolving WARP IP rule could match, keep
// these queries inside WARP rather than leaking names via DIRECT DNS.
func (r *ruleRouter) dnsAction(host string) ruleAction {
	for _, rule := range r.rules {
		if rule.kind == "MATCH" || domainMatches(rule, host) {
			return rule.action
		}
		if rule.action == routeWarp && !rule.noResolve &&
			(rule.kind == "IP-CIDR" || rule.kind == "IP-CIDR6" || rule.kind == "GEOIP") {
			return routeWarp
		}
	}
	return routeWarp
}
func (r *ruleRouter) count(a ruleAction, err error) {
	if err != nil {
		r.failedConnect.Add(1)
	} else if a == routeDirect {
		r.direct.Add(1)
	} else {
		r.warp.Add(1)
	}
}

func (r *ruleRouter) resolve(ctx context.Context, a ruleAction, host string, family int) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil && !isFakeAddress(ip) {
		return ip.Unmap(), nil
	}
	key := resolutionKey{a, host, family}
	r.cacheMu.Lock()
	cached, ok := r.cache[key]
	r.cacheMu.Unlock()
	if ok && time.Now().Before(cached.until) {
		return cached.ip, nil
	}
	types := []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA}
	if family == 6 {
		types[0], types[1] = types[1], types[0]
	}
	for _, typ := range types {
		name, err := dnsmessage.NewName(host + ".")
		if err != nil {
			return netip.Addr{}, err
		}
		var id [2]byte
		if _, err := rand.Read(id[:]); err != nil {
			return netip.Addr{}, err
		}
		msg := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: name, Type: typ, Class: dnsmessage.ClassINET}}}
		q, err := msg.Pack()
		if err != nil {
			return netip.Addr{}, err
		}
		response, err := r.exchangeDNS(ctx, a, q)
		if err != nil {
			continue
		}
		var answer dnsmessage.Message
		if err = answer.Unpack(response); err != nil || answer.RCode != dnsmessage.RCodeSuccess {
			continue
		}
		ip, ttl := dnsAnswerAddress(answer, host, typ)
		if ip.IsValid() {
			if ttl > 0 {
				r.cacheMu.Lock()
				if len(r.cache) >= 4096 {
					for k, v := range r.cache {
						if time.Now().After(v.until) {
							delete(r.cache, k)
						}
					}
					if len(r.cache) >= 4096 {
						for k := range r.cache {
							delete(r.cache, k)
							break
						}
					}
				}
				r.cache[key] = resolutionEntry{ip, time.Now().Add(time.Duration(ttl) * time.Second)}
				r.cacheMu.Unlock()
			}
			return ip, nil
		}
	}
	return netip.Addr{}, errors.New("no real DNS address")
}

// Only the queried RR type and owners on the requested name's CNAME
// chain may supply a routing candidate. TTL is bounded by the entire chain.
func dnsAnswerAddress(answer dnsmessage.Message, host string, typ dnsmessage.Type) (netip.Addr, uint32) {
	if answer.Truncated || (typ != dnsmessage.TypeA && typ != dnsmessage.TypeAAAA) {
		return netip.Addr{}, 0
	}
	host = normalizedDomain(host)
	ttl := uint32(120)
	seen := make(map[string]bool, 8)
	for len(seen) < 16 && !seen[host] {
		seen[host] = true
		var alias string
		var aliasTTL uint32
		var ip netip.Addr
		var ipTTL uint32
		for _, rr := range answer.Answers {
			if rr.Header.Class != dnsmessage.ClassINET || normalizedDomain(rr.Header.Name.String()) != host {
				continue
			}
			switch v := rr.Body.(type) {
			case *dnsmessage.CNAMEResource:
				if rr.Header.Type != dnsmessage.TypeCNAME {
					continue
				}
				next := normalizedDomain(v.CNAME.String())
				if !validRuleDomain(next) || (alias != "" && alias != next) {
					return netip.Addr{}, 0
				}
				if alias == "" {
					alias, aliasTTL = next, rr.Header.TTL
				} else {
					aliasTTL = min(aliasTTL, rr.Header.TTL)
				}
			case *dnsmessage.AResource:
				if typ == dnsmessage.TypeA && rr.Header.Type == typ && !ip.IsValid() {
					candidate := netip.AddrFrom4(v.A)
					if !candidate.IsUnspecified() && !isFakeAddress(candidate) {
						ip, ipTTL = candidate, rr.Header.TTL
					}
				}
			case *dnsmessage.AAAAResource:
				if typ == dnsmessage.TypeAAAA && rr.Header.Type == typ && !ip.IsValid() {
					candidate := netip.AddrFrom16(v.AAAA)
					if !candidate.Is4In6() && !candidate.IsUnspecified() && !isFakeAddress(candidate) {
						ip, ipTTL = candidate, rr.Header.TTL
					}
				}
			}
		}
		if alias != "" {
			// An owner may not simultaneously be a CNAME and address.
			if ip.IsValid() {
				return netip.Addr{}, 0
			}
			host, ttl = alias, min(ttl, aliasTTL)
			continue
		}
		if ip.IsValid() {
			return ip, min(ttl, ipTTL)
		}
		break
	}
	return netip.Addr{}, 0
}

func (r *ruleRouter) exchangeDNS(ctx context.Context, a ruleAction, query []byte) ([]byte, error) {
	if len(query) < 12 || len(query) > 65535 {
		return nil, errors.New("invalid DNS query size")
	}
	servers := r.dns
	if a == routeDirect {
		servers = r.directDNS
	}
	for _, server := range servers {
		attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
		addr := netip.AddrPortFrom(server, 53).String()
		if a == routeDirect {
			udpCtx, stopUDP := context.WithTimeout(attempt, 1200*time.Millisecond)
			uc, e := r.directDial(udpCtx, "udp", addr)
			if e == nil {
				response, e := dnsUDPRoundTrip(udpCtx, uc, query)
				_ = uc.Close()
				stopUDP()
				if e == nil && response[2]&2 == 0 {
					cancel()
					return response, nil
				}
			} else {
				stopUDP()
			}
		}
		var conn net.Conn
		var err error
		if a == routeDirect {
			conn, err = r.directDial(attempt, "tcp", addr)
		} else {
			conn, err = r.warpDial(attempt, addr)
		}
		if err == nil {
			response, e := dnsTCPRoundTrip(attempt, conn, query)
			_ = conn.Close()
			cancel()
			if e == nil {
				return response, nil
			}
		} else {
			cancel()
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, errors.New("DNS upstream failed")
}
func dnsTCPRoundTrip(ctx context.Context, conn net.Conn, query []byte) ([]byte, error) {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame, uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var n [2]byte
	if _, err := io.ReadFull(conn, n[:]); err != nil {
		return nil, err
	}
	b := make([]byte, int(binary.BigEndian.Uint16(n[:])))
	if _, err := io.ReadFull(conn, b); err != nil {
		return nil, err
	}
	// The trusted selected DNS transport must answer this query.
	if !validDNSReply(query, b) {
		return nil, errors.New("invalid DNS response")
	}
	return b, nil
}

func validDNSReply(query, response []byte) bool {
	var q, r dnsmessage.Message
	if q.Unpack(query) != nil || r.Unpack(response) != nil || !r.Response || r.ID != q.ID || r.OpCode != q.OpCode || len(q.Questions) != 1 || len(r.Questions) != 1 {
		return false
	}
	a, b := q.Questions[0], r.Questions[0]
	return a.Type == b.Type && a.Class == b.Class && strings.EqualFold(a.Name.String(), b.Name.String())
}
func dnsUDPRoundTrip(ctx context.Context, conn net.Conn, query []byte) ([]byte, error) {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	b := make([]byte, 65535)
	n, err := conn.Read(b)
	if err != nil {
		return nil, err
	}
	b = b[:n]
	if !validDNSReply(query, b) {
		return nil, errors.New("invalid DNS response")
	}
	return b, nil
}

func (r *ruleRouter) targetFailure(err error) {
	if errors.Is(err, errUnknownFake) {
		r.failedDNS.Add(1)
	} else {
		r.failedConnect.Add(1)
	}
}

func (r *ruleRouter) DialTCP(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		r.targetFailure(err)
		return nil, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		r.targetFailure(err)
		return nil, err
	}
	t, err := newRouteTarget(host, uint16(n))
	if err != nil {
		r.targetFailure(err)
		return nil, err
	}
	a, ip, err := r.decide(ctx, t)
	if err != nil {
		r.failedDNS.Add(1)
		return nil, err
	}
	if !ip.IsValid() {
		ip, err = r.resolve(ctx, a, t.host, t.family)
		if err != nil {
			r.failedDNS.Add(1)
			return nil, err
		}
	}
	addr := netip.AddrPortFrom(ip, t.port).String()
	var conn net.Conn
	if a == routeDirect {
		conn, err = r.directDial(ctx, "tcp", addr)
	} else {
		conn, err = r.warpDial(ctx, addr)
	}
	r.count(a, err)
	return conn, err
}
func (r *ruleRouter) DialUDP(ctx context.Context, host string, port uint16) (net.Conn, netip.AddrPort, error) {
	t, err := newRouteTarget(host, port)
	if err != nil {
		r.targetFailure(err)
		return nil, netip.AddrPort{}, err
	}
	a, ip, err := r.decide(ctx, t)
	if err != nil {
		r.failedDNS.Add(1)
		return nil, netip.AddrPort{}, err
	}
	if a == routeWarp && r.upstream != "" {
		err = errors.New("WARP two-hop general UDP unsupported")
		r.unsupportedUDP.Add(1)
		return nil, netip.AddrPort{}, err
	}
	if !ip.IsValid() {
		ip, err = r.resolve(ctx, a, t.host, t.family)
		if err != nil {
			r.failedDNS.Add(1)
			return nil, netip.AddrPort{}, err
		}
	}
	target := netip.AddrPortFrom(ip, port)
	var conn net.Conn
	if a == routeDirect {
		conn, err = r.directDial(ctx, "udp", target.String())
	} else {
		err = errors.New("no matching tunnel address for UDP")
		for _, local := range r.local {
			if local.Is4() == ip.Is4() {
				conn, err = r.tun.DialUDPAddrPort(netip.AddrPortFrom(local, 0), target)
				break
			}
		}
	}
	r.count(a, err)
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	reply := target
	// Preserve the destination the client originally addressed (virtual IP).
	if t.original.IsValid() {
		reply = netip.AddrPortFrom(t.original, port)
	}
	return conn, reply, nil
}
