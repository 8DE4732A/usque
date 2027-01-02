//go:build linux && !android

package mobile

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Diniboy1123/usque/internal"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Real TUN fd -> gVisor -> fake DNS -> SOCKS5 -> per-flow direct or WARP
// route. WARP's peer is simulated using the real second netstack, not a
// network-dial mock, so address family/UDP binding errors are observable.
func TestRuleModeFakeDNSAndUDPEgress(t *testing.T) {
	t.Run("domain", func(t *testing.T) { testRuleModeFakeDNSAndUDPEgress(t, false) })
	t.Run("geosite-geoip", func(t *testing.T) { testRuleModeFakeDNSAndUDPEgress(t, true) })
}
func testRuleModeFakeDNSAndUDPEgress(t *testing.T, geo bool) {
	locals := []netip.Addr{netip.MustParseAddr("100.96.0.6"), netip.MustParseAddr("fd00::6")}
	inner, netw, err := netstack.CreateNetTUN(locals, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, 1280)
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	closeInner := func() { once.Do(func() { _ = inner.Close() }) }
	defer closeInner()
	peerDone := make(chan struct{})
	go func() {
		defer close(peerDone)
		for {
			b := make([]byte, 1280)
			sizes := []int{0}
			if _, e := inner.Read([][]byte{b}, sizes, 0); e != nil {
				return
			}
			n := sizes[0]
			if n < 28 {
				continue
			}
			var src, dst netip.Addr
			var hdr int
			switch b[0] >> 4 {
			case 4:
				hdr = int(b[0]&15) * 4
				if b[9] != 17 {
					continue
				}
				src = netip.AddrFrom4([4]byte(b[12:16]))
				dst = netip.AddrFrom4([4]byte(b[16:20]))
			case 6:
				hdr = 40
				if n < 48 || b[6] != 17 {
					continue
				}
				src = netip.AddrFrom16([16]byte(b[8:24]))
				dst = netip.AddrFrom16([16]byte(b[24:40]))
			default:
				continue
			}
			if n < hdr+8 {
				continue
			}
			payload := append([]byte("WARP-"), b[hdr+8:n]...)
			response := udpPacket(dst, src, binary.BigEndian.Uint16(b[hdr+2:hdr+4]), binary.BigEndian.Uint16(b[hdr:hdr+2]), payload)
			if _, e := inner.Write([][]byte{response}, 0); e != nil {
				return
			}
		}
	}()
	defer func() { closeInner(); <-peerDone }()
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = echo.Close() }()
	go func() {
		b := make([]byte, 1024)
		for {
			n, peer, e := echo.ReadFromUDP(b)
			if e != nil {
				return
			}
			_, _ = echo.WriteToUDP(append([]byte("DIRECT-"), b[:n]...), peer)
		}
	}()
	port := uint16(echo.LocalAddr().(*net.UDPAddr).Port)
	protector := &mockProtector{allow: true}
	text := "DOMAIN-SUFFIX,direct.test,DIRECT\nMATCH,WARP"
	var sitePath, ipPath string
	if geo {
		dir := t.TempDir()
		sitePath, ipPath = filepath.Join(dir, "geosite.dat"), filepath.Join(dir, "geoip.dat")
		if err := os.WriteFile(sitePath, geoTestGroup("DIRECT", geoDomain(2, "direct.test", "")), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ipPath, geoTestGroup("WARP", geoCIDR("203.0.113.0/24"), geoCIDR("2001:db8::/32")), 0600); err != nil {
			t.Fatal(err)
		}
		text = "GEOSITE,DIRECT,DIRECT\nGEOIP,WARP,WARP\nMATCH,DIRECT"
	}
	rules, err := compileRoutingRules(text, sitePath, ipPath)
	if err != nil {
		t.Fatal(err)
	}
	router, err := newRuleRouterFromRules(rules, protector, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil, locals, netw, "")
	if err != nil {
		t.Fatal(err)
	}
	// Simulate upstream DNS results without external Internet or credentials.
	for _, family := range []int{4, 6} {
		router.cache[resolutionKey{routeDirect, "direct.test", family}] = resolutionEntry{netip.MustParseAddr("127.0.0.1"), time.Now().Add(time.Minute)}
	}
	router.cache[resolutionKey{routeWarp, "warp.test", 4}] = resolutionEntry{netip.MustParseAddr("203.0.113.7"), time.Now().Add(time.Minute)}
	router.cache[resolutionKey{routeWarp, "warp.test", 6}] = resolutionEntry{netip.MustParseAddr("2001:db8::7"), time.Now().Add(time.Minute)}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	server, err := internal.NewSOCKS5Server(internal.SOCKS5Config{Addr: addr, DialTCP: router.DialTCP, DialRoutedUDP: router.DialUDP, UDPTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Start() }()
	defer func() {
		_ = server.Close()
		select {
		case e := <-done:
			if e != nil {
				t.Error(e)
			}
		case <-time.After(time.Second):
			t.Error("SOCKS stop timeout")
		}
	}()
	select {
	case <-server.Ready():
	case e := <-done:
		t.Fatalf("SOCKS failed: %v", e)
	case <-time.After(time.Second):
		t.Fatal("not ready")
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fds[1]) }()
	core := NewTunnelController()
	core.rules = router
	bridge := NewTun2SocksController()
	if err = bridge.StartFullRules(fds[0], locals[0].String(), locals[1].String(), "1.1.1.1", addr, 1280, core); err != nil {
		t.Fatal(err)
	}
	defer bridge.Stop()
	send := func(src, dst netip.Addr, sport, dport uint16, p []byte) (netip.Addr, []byte) {
		t.Helper()
		if _, err := unix.Write(fds[1], udpPacket(src, dst, sport, dport, p)); err != nil {
			t.Fatal(err)
		}
		ready, err := pollTestPacket(fds[1])
		if err != nil || ready == 0 {
			t.Fatalf("no reply (%v): core %s bridge %s", err, core.GetStatsJson(), bridge.GetStatsJson())
		}
		b := make([]byte, 2048)
		n, err := unix.Read(fds[1], b)
		if err != nil || n < 28 {
			t.Fatalf("short reply %v", err)
		}
		hdr := 20
		source := netip.Addr{}
		switch b[0] >> 4 {
		case 4:
			hdr = int(b[0]&15) * 4
			source = netip.AddrFrom4([4]byte(b[12:16]))
		case 6:
			hdr = 40
			source = netip.AddrFrom16([16]byte(b[8:24]))
		default:
			t.Fatal("unexpected packet family")
		}
		if n < hdr+8 {
			t.Fatal("short UDP")
		}
		return source, b[hdr+8 : n]
	}
	for idx, tc := range []struct {
		host, expect string
		src, dns     netip.Addr
		typ          dnsmessage.Type
	}{{"direct.test", "DIRECT-", locals[0], netip.MustParseAddr("1.1.1.1"), dnsmessage.TypeA}, {"warp.test", "WARP-", locals[0], netip.MustParseAddr("1.1.1.1"), dnsmessage.TypeA}, {"direct.test", "DIRECT-", locals[1], netip.MustParseAddr("2606:4700:4700::1111"), dnsmessage.TypeAAAA}, {"warp.test", "WARP-", locals[1], netip.MustParseAddr("2606:4700:4700::1111"), dnsmessage.TypeAAAA}} {
		_, answer := send(tc.src, tc.dns, uint16(41000+idx), 53, testDNSQuery(t, tc.host, tc.typ))
		ip := fakeFromAnswer(t, answer)
		for i := 0; i < 3; i++ {
			src, payload := send(tc.src, ip, uint16(42000+idx), port, []byte("hello"))
			if src != ip || string(payload) != tc.expect+"hello" {
				t.Fatalf("route mismatch %v %q want %v %q", src, payload, ip, tc.expect)
			}
		}
	}
	if router.direct.Load() != 2 || router.warp.Load() != 2 || router.dnsCount.Load() != 4 || protector.calls.Load() < 2 {
		t.Fatalf("unexpected counters %s", core.GetStatsJson())
	}
}

// TCP plain DNS is intercepted too (e.g. resolver retries after truncation).
func TestRuleDNSStream(t *testing.T) {
	r := newTestRouter(t, "MATCH,WARP", &mockProtector{allow: true})
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.serveDNSStream(ctx, b) }()
	q := testDNSQuery(t, "stream.test", dnsmessage.TypeA)
	reply, err := dnsTCPRoundTrip(ctx, a, q)
	if err != nil {
		t.Fatal(err)
	}
	if ip := fakeFromAnswer(t, reply); !fakeV4.Contains(ip) {
		t.Fatal(ip)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected canceled stream to terminate")
		}
	case <-time.After(time.Second):
		t.Fatal("DNS stream did not close")
	}
}
