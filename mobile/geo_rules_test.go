package mobile

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func geoBytes(field uint64, data []byte) []byte {
	b := binary.AppendUvarint(nil, field<<3|2)
	b = binary.AppendUvarint(b, uint64(len(data)))
	return append(b, data...)
}
func geoInt(field, value uint64) []byte {
	return binary.AppendUvarint(binary.AppendUvarint(nil, field<<3), value)
}
func geoTestGroup(name string, entries ...[]byte) []byte {
	b := geoBytes(1, []byte(name))
	for _, e := range entries {
		b = append(b, geoBytes(2, e)...)
	}
	return geoBytes(1, b)
}
func geoDomain(typ uint64, domain string, attr string) []byte {
	b := append(geoInt(1, typ), geoBytes(2, []byte(domain))...)
	if attr != "" {
		b = append(b, geoBytes(3, geoBytes(1, []byte(attr)))...)
	}
	return b
}
func geoCIDR(prefix string) []byte {
	p := netip.MustParsePrefix(prefix)
	return append(geoBytes(1, p.Addr().AsSlice()), geoInt(2, uint64(p.Bits()))...)
}
func TestGeoRules(t *testing.T) {
	dir := t.TempDir()
	site := filepath.Join(dir, "geosite.dat")
	ip := filepath.Join(dir, "geoip.dat")
	if err := os.WriteFile(site, geoTestGroup("TEST", geoDomain(2, "example.com", "cn"), geoDomain(3, "exact.test", ""), geoDomain(0, "needle", ""), geoDomain(1, "^pattern[0-9]+[.]test$", "")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ip, geoTestGroup("US", geoCIDR("203.0.113.0/24"), geoCIDR("2001:db8::/32")), 0600); err != nil {
		t.Fatal(err)
	}
	rules, err := compileRoutingRules("DOMAIN,deny.example.com,WARP\ngeosite:test,DIRECT\nGEOIP,US,DIRECT,no-resolve\nMATCH,WARP", site, ip)
	if err != nil {
		t.Fatal(err)
	}
	r := &ruleRouter{rules: rules}
	for host, want := range map[string]ruleAction{"deny.example.com": routeWarp, "example.com": routeDirect, "sub.example.com": routeDirect, "notexample.com": routeWarp, "exact.test": routeDirect, "sub.exact.test": routeWarp, "myneedle.test": routeDirect, "pattern12.test": routeDirect, "203.0.113.1": routeDirect, "2001:db8::1": routeDirect, "192.0.2.1": routeWarp} {
		target, e := newRouteTarget(host, 443)
		if e != nil {
			t.Fatal(e)
		}
		got, _, err := r.decide(context.Background(), target)
		if err != nil || got != want {
			t.Errorf("%s = %v want %v", host, got, want)
		}
	}
	if r.dnsAction("sub.example.com") != routeDirect {
		t.Fatal("geosite not used by DNS")
	}
	// no-resolve must skip a fake address even if the domain would resolve
	// to an address in the selected country. Normal GEOIP retains the
	// exact WARP-resolved candidate for the subsequent dial.
	r.cache = map[resolutionKey]resolutionEntry{{routeWarp, "fake.test", 4}: {netip.MustParseAddr("203.0.113.8"), time.Now().Add(time.Minute)}}
	fake, err := allocateFake("fake.test", false)
	if err != nil {
		t.Fatal(err)
	}
	target, err := newRouteTarget(fake.String(), 443)
	if err != nil {
		t.Fatal(err)
	}
	if got, _, err := r.decide(context.Background(), target); err != nil || got != routeWarp {
		t.Fatal("GEOIP no-resolve matched a domain")
	}
	r.rules, err = compileRoutingRules("GEOIP,US,DIRECT\nMATCH,WARP", "", ip)
	if err != nil {
		t.Fatal(err)
	}
	if got, candidate, err := r.decide(context.Background(), target); err != nil || got != routeDirect || candidate.String() != "203.0.113.8" {
		t.Fatalf("GEOIP resolved route: %v %v", got, candidate)
	}

	rules, err = compileRoutingRules("GEOSITE,test@cn,DIRECT\nMATCH,WARP", site, "")
	if err != nil || !rules[0].site.matches("example.com") || rules[0].site.matches("exact.test") {
		t.Fatalf("attribute filter: %v", err)
	}
	for _, bad := range []string{"GEOSITE,missing,DIRECT", "GEOIP,missing,DIRECT", "GEOSITE,test@missing,DIRECT", "GEOSITE,test,DIRECT,no-resolve", "GEOIP,us@cn,DIRECT"} {
		if _, err = compileRoutingRules(bad, site, ip); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if err = ValidateRoutingRules("GEOIP,US,DIRECT"); err == nil {
		t.Fatal("missing database accepted")
	}
	if err = os.WriteFile(site, []byte{10, 255, 255}, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = InspectGeoData(ip, "geosite"); err == nil {
		t.Fatal("wrong database file type accepted")
	}
	if _, err = InspectGeoData(site, "geosite"); err == nil {
		t.Fatal("truncated file accepted")
	}
}

func TestExternalGeoDatabases(t *testing.T) {
	dir := os.Getenv("USQUE_TEST_GEODATA")
	if dir == "" {
		t.Skip("set USQUE_TEST_GEODATA to a directory with genuine V2Fly databases")
	}
	site := filepath.Join(dir, "geosite.dat")
	ip := filepath.Join(dir, "geoip.dat")
	rules, err := compileRoutingRules("GEOSITE,google,WARP\nGEOSITE,cn,DIRECT\nGEOSITE,geolocation-!cn,WARP\nGEOIP,CN,DIRECT\nGEOIP,US,WARP\nMATCH,WARP", site, ip)
	if err != nil {
		t.Fatal(err)
	}
	if !rules[0].site.matches("www.google.com") || !rules[1].site.matches("www.baidu.com") || !rules[4].geoIP.matches(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("unexpected real database matches")
	}
	if _, err := InspectGeoData(ip, "geoip"); err != nil {
		t.Fatal(err)
	}
	groups, err := InspectGeoData(site, "geosite")
	if err != nil || !strings.Contains(groups, "google") {
		t.Fatalf("list groups: %v", err)
	}
}

func TestGeoStrictWireTypesAndBoundedIndexes(t *testing.T) {
	dir := t.TempDir()
	ip := filepath.Join(dir, "geoip.dat")
	site := filepath.Join(dir, "geosite.dat")
	wrongPrefix := append(geoBytes(1, []byte{192, 0, 2, 0}), geoBytes(2, []byte{24})...)
	if err := os.WriteFile(ip, geoTestGroup("wrong", wrongPrefix), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRoutingRulesWithGeo("GEOIP,wrong,DIRECT", "", ip); err == nil {
		t.Fatal("invalid prefix fell back to /0")
	}
	wrongType := append(geoBytes(1, []byte{2}), geoBytes(2, []byte("example.com"))...)
	if err := os.WriteFile(site, geoTestGroup("wrong", wrongType), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRoutingRulesWithGeo("GEOSITE,wrong,DIRECT", site, ""); err == nil {
		t.Fatal("invalid type fell back to substring")
	}
	for _, entry := range []struct {
		kind string
		data []byte
	}{
		{"site", geoTestGroup("test", geoDomain(2, "a.test", ""), geoDomain(2, "b.test", ""))},
		{"ip", geoTestGroup("test", geoCIDR("192.0.2.0/24"), geoCIDR("198.51.100.0/24"))},
	} {
		var data []byte
		if err := scanGeoProto(entry.data, func(_ int, _ uint64, d []byte, _ uint64) error { data = d; return nil }); err != nil {
			t.Fatal(err)
		}
		if entry.kind == "site" {
			if _, err := parseGeoSite(data, "", 1); err == nil {
				t.Fatal("site exceeded index limit")
			}
		} else if _, err := parseGeoIP(data, 1); err == nil {
			t.Fatal("IP exceeded index limit")
		}
	}
}

// After evaluating a GEOIP rule, dialing must use that exact IP even
// when the selected outbound differs from the DNS lookup's outbound.
func TestGeoIPFallbackRetainsCheckedAddress(t *testing.T) {
	ipPath := filepath.Join(t.TempDir(), "geoip.dat")
	if err := os.WriteFile(ipPath, geoTestGroup("US", geoCIDR("203.0.113.0/24")), 0600); err != nil {
		t.Fatal(err)
	}
	checked := netip.MustParseAddr("192.0.2.17")
	host := "candidate.test"
	for _, text := range []string{
		"GEOIP,US,WARP\nMATCH,DIRECT",
		"GEOIP,US,WARP\nDOMAIN,candidate.test,DIRECT\nMATCH,WARP",
		"GEOIP,US,DIRECT\nMATCH,WARP",
		"GEOIP,US,DIRECT",
	} {
		t.Run(text, func(t *testing.T) {
			rules, err := compileRoutingRules(text, "", ipPath)
			if err != nil {
				t.Fatal(err)
			}
			r := &ruleRouter{rules: rules, dns: []netip.Addr{netip.MustParseAddr("1.1.1.1")}, directDNS: []netip.Addr{netip.MustParseAddr("1.1.1.1")}, cache: map[resolutionKey]resolutionEntry{{routeWarp, host, 4}: {checked, time.Now().Add(time.Minute)}}}
			wantAction := routeWarp
			if strings.Contains(text, "MATCH,DIRECT") || strings.Contains(text, "DOMAIN,candidate.test,DIRECT") {
				wantAction = routeDirect
			}
			fake, err := allocateFake(host, false)
			if err != nil {
				t.Fatal(err)
			}
			target, err := newRouteTarget(fake.String(), 443)
			if err != nil {
				t.Fatal(err)
			}
			if got, addr, err := r.decide(context.Background(), target); err != nil || got != wantAction || addr != checked {
				t.Fatalf("route=%v address=%v err=%v", got, addr, err)
			}
			var dialed int
			checkDial := func(action ruleAction, address string) (net.Conn, error) {
				if action != wantAction || address != netip.AddrPortFrom(checked, 443).String() {
					t.Fatalf("policy-checked address replaced: route=%v addr=%s", action, address)
				}
				dialed++
				a, b := net.Pipe()
				_ = b.Close()
				return a, nil
			}
			r.directDial = func(_ context.Context, _ string, addr string) (net.Conn, error) { return checkDial(routeDirect, addr) }
			r.warpDial = func(_ context.Context, addr string) (net.Conn, error) { return checkDial(routeWarp, addr) }
			c, err := r.DialTCP(context.Background(), "tcp", netip.AddrPortFrom(fake, 443).String())
			if err != nil {
				t.Fatal(err)
			}
			_ = c.Close()
			if wantAction == routeDirect {
				c, reply, err := r.DialUDP(context.Background(), fake.String(), 443)
				if err != nil {
					t.Fatal(err)
				}
				_ = c.Close()
				if reply.Addr() != fake || dialed != 2 {
					t.Fatalf("UDP did not preserve synthetic address or dial: %v %d", reply, dialed)
				}
			} else if dialed != 1 {
				t.Fatal(dialed)
			}
			// A domain rule before every resolving IP rule is still free
			// to use its own selected DNS route.
			r.rules, err = compileRoutingRules("DOMAIN,candidate.test,DIRECT\nGEOIP,US,WARP\nMATCH,WARP", "", ipPath)
			if err != nil {
				t.Fatal(err)
			}
			if action, addr, err := r.decide(context.Background(), target); err != nil || action != routeDirect || addr.IsValid() {
				t.Fatalf("early domain rule used stale IP: %v %v %v", action, addr, err)
			}
		})
	}
}
