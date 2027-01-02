package mobile

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type mockProtector struct {
	allow bool
	calls atomic.Int32
}

func (p *mockProtector) Protect(fd int) bool { p.calls.Add(1); return p.allow }
func newTestRouter(t *testing.T, text string, protect *mockProtector) *ruleRouter {
	t.Helper()
	r, e := newRuleRouter(text, protect, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil, nil, nil, "")
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func TestOrderedRulesAndFallback(t *testing.T) {
	r := newTestRouter(t, "DOMAIN,api.example.com,WARP\nDOMAIN-SUFFIX,example.com,DIRECT\nIP-CIDR,192.168.0.0/16,DIRECT,no-resolve\nIP-CIDR6,fd00::/8,DIRECT,no-resolve\nMATCH,WARP", &mockProtector{allow: true})
	for _, tc := range []struct {
		host string
		want ruleAction
	}{{"api.example.com", routeWarp}, {"shop.example.com", routeDirect}, {"example.com", routeDirect}, {"badexample.com", routeWarp}, {"192.168.1.5", routeDirect}, {"fd00::1", routeDirect}, {"8.8.8.8", routeWarp}} {
		target, e := newRouteTarget(tc.host, 443)
		if e != nil {
			t.Fatal(e)
		}
		got, _, err := r.decide(context.Background(), target)
		if err != nil || got != tc.want {
			t.Errorf("%s -> %v want %v", tc.host, got, tc.want)
		}
	}
	for _, bad := range []string{"IP-CIDR6,1.2.3.4/24,WARP", "DOMAIN,abc,DROP", "MATCH,WARP\nDOMAIN,a,DIRECT", "DOMAIN-SUFFIX,,DIRECT"} {
		if ValidateRoutingRules(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func testDNSQuery(t *testing.T, host string, typ dnsmessage.Type) []byte {
	t.Helper()
	n, e := dnsmessage.NewName(host + ".")
	if e != nil {
		t.Fatal(e)
	}
	msg := dnsmessage.Message{Header: dnsmessage.Header{ID: 9, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: n, Type: typ, Class: dnsmessage.ClassINET}}}
	b, e := msg.Pack()
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func fakeFromAnswer(t *testing.T, b []byte) netip.Addr {
	t.Helper()
	var msg dnsmessage.Message
	if err := msg.Unpack(b); err != nil || len(msg.Answers) != 1 {
		t.Fatalf("bad fake DNS %v %v", msg, err)
	}
	switch v := msg.Answers[0].Body.(type) {
	case *dnsmessage.AResource:
		return netip.AddrFrom4(v.A)
	case *dnsmessage.AAAAResource:
		return netip.AddrFrom16(v.AAAA)
	}
	t.Fatal("wrong fake resource")
	return netip.Addr{}
}
func TestFakeDNSRestoresDomainAndAvoidsAlias(t *testing.T) {
	r := newTestRouter(t, "DOMAIN-SUFFIX,example.com,DIRECT\nMATCH,WARP", &mockProtector{allow: true})
	ctx := context.Background()
	a := fakeFromAnswer(t, r.answerDNS(ctx, testDNSQuery(t, "example.com", dnsmessage.TypeA), true))
	again := fakeFromAnswer(t, r.answerDNS(ctx, testDNSQuery(t, "EXAMPLE.COM", dnsmessage.TypeA), false))
	b := fakeFromAnswer(t, r.answerDNS(ctx, testDNSQuery(t, "other.test", dnsmessage.TypeA), true))
	v6 := fakeFromAnswer(t, r.answerDNS(ctx, testDNSQuery(t, "example.com", dnsmessage.TypeAAAA), true))
	if a != again || a == b || !fakeV4.Contains(a) || !fakeV6.Contains(v6) {
		t.Fatal("fake pool allocation")
	}
	for _, ip := range []netip.Addr{a, v6} {
		target, e := newRouteTarget(ip.String(), 443)
		if e != nil || target.host != "example.com" {
			t.Fatalf("restore %v %v", target, e)
		}
		action, _, err := r.decide(ctx, target)
		if err != nil || action != routeDirect {
			t.Fatal(action)
		}
	}
	if _, err := newRouteTarget("198.18.0.1", 443); err == nil {
		t.Fatal("unknown virtual IP was routed")
	}
	q := testDNSQuery(t, "example.com", dnsmessage.Type(65))
	var msg dnsmessage.Message
	if err := msg.Unpack(r.answerDNS(ctx, q, true)); err != nil || len(msg.Answers) != 0 {
		t.Fatal("HTTPS hints should be suppressed")
	}
}
func TestDirectProtectionFailsClosed(t *testing.T) {
	p := &mockProtector{}
	r := newTestRouter(t, "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\nMATCH,WARP", p)
	warped := false
	r.warpDial = func(context.Context, string) (net.Conn, error) {
		warped = true
		return nil, errors.New("unexpected WARP fallback")
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	conn, err := r.DialTCP(context.Background(), "tcp", l.Addr().String())
	if conn != nil {
		_ = conn.Close()
	}
	if err == nil || p.calls.Load() == 0 || warped {
		t.Fatalf("bad protection result: %v %v", p.calls.Load(), err)
	}
}
func TestRoutedDomainTCPSOCKSUsesResolvedAddress(t *testing.T) {
	p := &mockProtector{allow: true}
	r := newTestRouter(t, "DOMAIN-SUFFIX,example.com,DIRECT\nMATCH,WARP", p)
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = l.Close() }()
	ap := netip.MustParseAddrPort(l.Addr().String())
	r.cache[resolutionKey{routeDirect, "example.com", 4}] = resolutionEntry{ap.Addr(), time.Now().Add(time.Minute)}
	fake, e := allocateFake("example.com", false)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, e := r.DialTCP(ctx, "tcp", netip.AddrPortFrom(fake, ap.Port()).String())
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = c.Close() }()
	accepted := make(chan bool, 1)
	go func() {
		conn, e := l.Accept()
		if e == nil {
			_ = conn.Close()
		}
		accepted <- e == nil
	}()
	select {
	case ok := <-accepted:
		if !ok {
			t.Fatal("direct connect failed")
		}
	case <-ctx.Done():
		t.Fatal("direct connect timeout")
	}
	if r.direct.Load() != 1 || r.warp.Load() != 0 || p.calls.Load() == 0 {
		t.Fatal("wrong route")
	}
}
func TestWARPDoubleHopRejectsNonDNSUDP(t *testing.T) {
	r := newTestRouter(t, "MATCH,WARP", &mockProtector{allow: true})
	r.upstream = "127.0.0.1:1080"
	if c, _, err := r.DialUDP(context.Background(), "8.8.8.8", 443); err == nil || c != nil {
		t.Fatal("unsupported WARP double-hop UDP did not fail closed")
	}
}

func TestDNSResolutionUsesSeparateOutboundsAndCaches(t *testing.T) {
	r := newTestRouter(t, "MATCH,WARP", &mockProtector{allow: true})
	var direct, warp atomic.Int32
	fakeResolver := func(ip [4]byte, tcp bool) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer func() { _ = b.Close() }()
			var query []byte
			if tcp {
				var size [2]byte
				if _, e := io.ReadFull(b, size[:]); e != nil {
					return
				}
				query = make([]byte, int(binary.BigEndian.Uint16(size[:])))
				if _, e := io.ReadFull(b, query); e != nil {
					return
				}
			} else {
				buf := make([]byte, 512)
				n, e := b.Read(buf)
				if e != nil {
					return
				}
				query = buf[:n]
			}
			var q dnsmessage.Message
			if q.Unpack(query) != nil {
				return
			}
			rr := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: ip}}
			resp := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true}, Questions: q.Questions, Answers: []dnsmessage.Resource{rr}}
			raw, e := resp.Pack()
			if e != nil {
				return
			}
			if tcp {
				frame := make([]byte, len(raw)+2)
				binary.BigEndian.PutUint16(frame, uint16(len(raw)))
				copy(frame[2:], raw)
				raw = frame
			}
			_, _ = b.Write(raw)
		}()
		return a, nil
	}
	r.directDial = func(_ context.Context, network, address string) (net.Conn, error) {
		direct.Add(1)
		if network != "udp" {
			t.Errorf("unexpected direct DNS transport %s", network)
		}
		return fakeResolver([4]byte{192, 0, 2, 1}, false)
	}
	r.warpDial = func(context.Context, string) (net.Conn, error) {
		warp.Add(1)
		return fakeResolver([4]byte{203, 0, 113, 1}, true)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for i := 0; i < 2; i++ {
		ip, e := r.resolve(ctx, routeDirect, "same.test", 4)
		if e != nil || ip.String() != "192.0.2.1" {
			t.Fatalf("direct dns %v %v", ip, e)
		}
		ip, e = r.resolve(ctx, routeWarp, "same.test", 4)
		if e != nil || ip.String() != "203.0.113.1" {
			t.Fatalf("warp dns %v %v", ip, e)
		}
	}
	if direct.Load() != 1 || warp.Load() != 1 {
		t.Fatalf("not cached per route: %d %d", direct.Load(), warp.Load())
	}
}

// The total is a sum of disjoint outcomes, not a packet loss counter.
func TestRuleFailureBreakdownAndFailClosed(t *testing.T) {
	r := newTestRouter(t, "IP-CIDR,203.0.113.0/24,WARP\nMATCH,DIRECT", &mockProtector{allow: true})
	r.dns = nil // force a required WARP DNS lookup failure without external traffic
	r.directDNS = nil
	calls := 0
	r.directDial = func(context.Context, string, string) (net.Conn, error) {
		calls++
		return nil, errors.New("unexpected direct fallback")
	}
	// An earlier IP rule could select WARP. A lookup error must never
	// cause either TCP or UDP to fall through to MATCH,DIRECT.
	for _, udp := range []bool{false, true} {
		if udp {
			if conn, _, err := r.DialUDP(context.Background(), "unknown.test", 443); err == nil || conn != nil {
				t.Fatal("UDP failed open")
			}
		} else if conn, err := r.DialTCP(context.Background(), "tcp", "unknown.test:443"); err == nil || conn != nil {
			t.Fatal("TCP failed open")
		}
	}
	if calls != 0 {
		t.Fatalf("DIRECT used after DNS failure: %d", calls)
	}

	// One unsupported UDP flow, one connection error, and one success.
	r.upstream = "127.0.0.1:1080"
	if conn, _, err := r.DialUDP(context.Background(), "203.0.113.1", 443); err == nil || conn != nil {
		t.Fatal("two-hop UDP unexpectedly supported")
	}
	if conn, err := r.DialTCP(context.Background(), "tcp", "192.0.2.1:443"); err == nil || conn != nil {
		t.Fatal("dial unexpectedly succeeded")
	}
	r.directDial = func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		_ = b.Close()
		return a, nil
	}
	conn, err := r.DialTCP(context.Background(), "tcp", "192.0.2.2:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	// A final resolution failure (without an earlier IP rule).
	r.rules, err = parseRoutingRules("MATCH,DIRECT")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.DialTCP(context.Background(), "tcp", "missing.test:80"); err == nil {
		t.Fatal("missing hostname unexpectedly resolved")
	}
	// A stale fake IP is a DNS mapping failure, not a transport failure.
	if _, err := r.DialTCP(context.Background(), "tcp", "[fd66:7573:7175:6500:0:0:ffff:ffff]:443"); err == nil {
		t.Fatal("unknown synthetic address accepted")
	}
	c := NewTunnelController()
	c.rules = r
	var stats map[string]int64
	if err := json.Unmarshal([]byte(c.GetStatsJson()), &stats); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]int64{"failedFlows": 6, "failedDNS": 4, "failedConnect": 1, "unsupportedUDP": 1, "directFlows": 1, "warpFlows": 0} {
		if stats[key] != want {
			t.Errorf("%s = %d want %d", key, stats[key], want)
		}
	}
}

func TestFakePoolExhaustionTelemetry(t *testing.T) {
	fakeAddresses.Lock()
	oldHosts, oldIDs := fakeAddresses.byHost, fakeAddresses.byID
	fakeAddresses.byHost = make(map[string]uint32, maxFakeHosts)
	fakeAddresses.byID = make(map[uint32]string)
	for i := 0; i < maxFakeHosts; i++ {
		fakeAddresses.byHost[strconv.Itoa(i)] = uint32(i)
	}
	fakeAddresses.Unlock()
	t.Cleanup(func() {
		fakeAddresses.Lock()
		fakeAddresses.byHost, fakeAddresses.byID = oldHosts, oldIDs
		fakeAddresses.Unlock()
	})
	r := newTestRouter(t, "MATCH,WARP", &mockProtector{allow: true})
	var response dnsmessage.Message
	if err := response.Unpack(r.answerDNS(context.Background(), testDNSQuery(t, "capacity.test", dnsmessage.TypeA), true)); err != nil || response.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("expected SERVFAIL: %v %v", response.RCode, err)
	}
	if r.poolExhausted.Load() != 1 || r.failedDNS.Load() != 0 {
		t.Fatal("pool exhaustion was not counted separately")
	}
}

func TestDNSAnswerCandidateCNAMEAndFamily(t *testing.T) {
	name := func(s string) dnsmessage.Name {
		n, e := dnsmessage.NewName(s + ".")
		if e != nil {
			t.Fatal(e)
		}
		return n
	}
	record := func(host string, typ dnsmessage.Type, ttl uint32, body dnsmessage.ResourceBody) dnsmessage.Resource {
		return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name(host), Type: typ, Class: dnsmessage.ClassINET, TTL: ttl}, Body: body}
	}
	a := record("alias.test", dnsmessage.TypeA, 60, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 7}})
	c := record("root.test", dnsmessage.TypeCNAME, 15, &dnsmessage.CNAMEResource{CNAME: name("alias.test")})
	unrelated := record("unrelated.test", dnsmessage.TypeA, 60, &dnsmessage.AResource{A: [4]byte{203, 0, 113, 1}})
	wrongFamily := record("alias.test", dnsmessage.TypeAAAA, 60, &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::7").As16()})
	msg := dnsmessage.Message{Answers: []dnsmessage.Resource{unrelated, wrongFamily, a, c}}
	if ip, ttl := dnsAnswerAddress(msg, "ROOT.test", dnsmessage.TypeA); ip.String() != "192.0.2.7" || ttl != 15 {
		t.Fatalf("incorrect CNAME candidate %v %d", ip, ttl)
	}
	if ip, _ := dnsAnswerAddress(msg, "root.test", dnsmessage.TypeAAAA); ip.String() != "2001:db8::7" {
		t.Fatal(ip)
	}
	for _, records := range [][]dnsmessage.Resource{
		{unrelated},
		{wrongFamily, c},
		{c, record("alias.test", dnsmessage.TypeCNAME, 15, &dnsmessage.CNAMEResource{CNAME: name("root.test")})},
		{c, record("alias.test", dnsmessage.TypeA, 60, &dnsmessage.AResource{A: [4]byte{198, 18, 0, 2}})},
	} {
		if ip, _ := dnsAnswerAddress(dnsmessage.Message{Answers: records}, "root.test", dnsmessage.TypeA); ip.IsValid() {
			t.Fatalf("unexpected candidate %v", ip)
		}
	}
}

func TestDNSNonAddressQueriesDoNotExposeAddresses(t *testing.T) {
	r := newTestRouter(t, "IP-CIDR,203.0.113.0/24,WARP\nMATCH,DIRECT", &mockProtector{allow: true})
	if r.dnsAction("example.test") != routeWarp {
		t.Fatal("unresolved WARP IP rule leaked DNS")
	}
	r.rules, _ = parseRoutingRules("DOMAIN,example.test,DIRECT\nIP-CIDR,203.0.113.0/24,WARP\nMATCH,WARP")
	if r.dnsAction("example.test") != routeDirect {
		t.Fatal("explicit earlier domain rule ignored")
	}
	r.warpDial = func(context.Context, string) (net.Conn, error) {
		t.Fatal("ANY should not reach upstream")
		return nil, nil
	}
	r.directDial = func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("ANY should not reach upstream")
		return nil, nil
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(r.answerDNS(context.Background(), testDNSQuery(t, "example.test", dnsmessage.Type(255)), true)); err != nil || len(reply.Answers) != 0 {
		t.Fatalf("ANY not suppressed: %v", err)
	}
	name, _ := dnsmessage.NewName("example.test.")
	a := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}}
	txt := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.TXTResource{TXT: []string{"ok"}}}
	message := dnsmessage.Message{Header: dnsmessage.Header{Response: true, AuthenticData: true}, Answers: []dnsmessage.Resource{txt, a}, Authorities: []dnsmessage.Resource{a}, Additionals: []dnsmessage.Resource{a}}
	raw, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	filtered, err := filterDNSAddressRecords(raw)
	if err != nil {
		t.Fatal(err)
	}
	var actual dnsmessage.Message
	if err := actual.Unpack(filtered); err != nil || actual.AuthenticData || len(actual.Answers) != 1 || actual.Answers[0].Header.Type != dnsmessage.TypeTXT || len(actual.Authorities) != 0 || len(actual.Additionals) != 0 {
		t.Fatalf("unsafe DNS filtering: %v %v", actual, err)
	}
}
