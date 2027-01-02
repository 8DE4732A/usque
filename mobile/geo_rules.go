package mobile

// The V2Ray GeoSite/GeoIP protobuf wire format (routercommon/common.proto).
// Read only referenced groups; keep immutable lookup indexes per VPN session.
// No third-party routing core or database is embedded.
import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
)

const maxGeoFile = 64 << 20
const maxGeoEntries = 1000000
const maxGeoGroups = 32

type geoDomainSet struct {
	exact, suffix map[string]struct{}
	plain         []string
	regex         []*regexp.Regexp
}

func (s *geoDomainSet) matches(host string) bool {
	if s == nil || host == "" {
		return false
	}
	if _, ok := s.exact[host]; ok {
		return true
	}
	for h := host; ; {
		if _, ok := s.suffix[h]; ok {
			return true
		}
		i := strings.IndexByte(h, '.')
		if i < 0 {
			break
		}
		h = h[i+1:]
	}
	for _, v := range s.plain {
		if strings.Contains(host, v) {
			return true
		}
	}
	for _, v := range s.regex {
		if v.MatchString(host) {
			return true
		}
	}
	return false
}

type geoIPSet struct {
	prefixes     map[netip.Prefix]struct{}
	bits4, bits6 []int
	inverse      bool
}

func (s *geoIPSet) matches(ip netip.Addr) bool {
	if s == nil || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	bits := s.bits6
	if ip.Is4() {
		bits = s.bits4
	}
	for _, n := range bits {
		if _, ok := s.prefixes[netip.PrefixFrom(ip, n).Masked()]; ok {
			return !s.inverse
		}
	}
	return s.inverse
}

func validGeoCode(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && !strings.ContainsRune("-_!.@", c) {
			return false
		}
	}
	return true
}

// scanGeoProto validates wire framing and skips unknown scalar fields.
func scanGeoProto(b []byte, visit func(int, uint64, []byte, uint64) error) error {
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 || tag>>3 == 0 || tag>>3 > (1<<29)-1 {
			return errors.New("invalid geodata protobuf tag")
		}
		b = b[n:]
		var data []byte
		var value uint64
		wire := tag & 7
		switch wire {
		case 0:
			value, n = binary.Uvarint(b)
			if n <= 0 {
				return errors.New("invalid geodata integer")
			}
			b = b[n:]
		case 1, 5:
			n = 8
			if wire == 5 {
				n = 4
			}
			if len(b) < n {
				return io.ErrUnexpectedEOF
			}
			b = b[n:]
		case 2:
			size, k := binary.Uvarint(b)
			if k <= 0 || size > uint64(len(b)-k) {
				return errors.New("invalid geodata field length")
			}
			b = b[k:]
			data = b[:int(size)]
			b = b[int(size):]
		default:
			return errors.New("unsupported geodata protobuf wire type")
		}
		if err := visit(int(tag>>3), wire, data, value); err != nil {
			return err
		}
	}
	return nil
}
func geoFile(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("database missing; download or import it in Settings")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	stat, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !stat.Mode().IsRegular() || stat.Size() < 1 || stat.Size() > maxGeoFile {
		return nil, errors.New("invalid geodata file size")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxGeoFile+1))
	if err == nil && len(b) > maxGeoFile {
		return nil, errors.New("geodata file too large")
	}
	return b, err
}
func geoGroups(path string) (map[string][]byte, error) {
	b, err := geoFile(path)
	if err != nil {
		return nil, err
	}
	groups := make(map[string][]byte)
	err = scanGeoProto(b, func(field int, wire uint64, data []byte, _ uint64) error {
		if field != 1 {
			return nil
		}
		if wire != 2 {
			return errors.New("invalid geodata entry")
		}
		var code string
		if err := scanGeoProto(data, func(f int, w uint64, d []byte, _ uint64) error {
			if f == 1 {
				if w != 2 {
					return errors.New("invalid geodata group name")
				}
				code = strings.ToLower(string(d))
			}
			return nil
		}); err != nil {
			return err
		}
		if !validGeoCode(code) || strings.Contains(code, "@") || groups[code] != nil {
			return errors.New("invalid or duplicate geodata group")
		}
		if len(groups) >= 8192 {
			return errors.New("too many geodata groups")
		}
		groups[code] = data
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(groups) == 0 {
		return nil, errors.New("no geodata groups")
	}
	return groups, nil
}

// InspectGeoData checks every group's record shape before Android installs
// a downloaded/imported database. Compilation additionally checks the selected
// group's domain values, regexes and options.
func InspectGeoData(path, kind string) (string, error) {
	groups, err := geoGroups(path)
	if err != nil {
		return "", err
	}
	if kind != "geosite" && kind != "geoip" {
		return "", errors.New("unknown geodata kind")
	}
	names := make([]string, 0, len(groups))
	for code, data := range groups {
		n := 0
		err = scanGeoProto(data, func(field int, wire uint64, entry []byte, _ uint64) error {
			if field != 2 {
				return nil
			}
			if wire != 2 {
				return errors.New("invalid geodata record")
			}
			n++
			var first, second uint64
			var raw []byte
			if err := scanGeoProto(entry, func(f int, w uint64, d []byte, v uint64) error {
				switch f {
				case 1:
					if kind == "geosite" {
						if w != 0 {
							return errors.New("expected geosite domain type")
						}
						first = v
					} else {
						if w != 2 {
							return errors.New("expected geoip address")
						}
						raw = d
					}
				case 2:
					if kind == "geosite" {
						if w != 2 {
							return errors.New("expected geosite domain value")
						}
						raw = d
					} else {
						if w != 0 {
							return errors.New("expected geoip prefix length")
						}
						second = v
					}
				}
				return nil
			}); err != nil {
				return err
			}
			if kind == "geosite" {
				if len(raw) == 0 || len(raw) > 2048 || first > 3 {
					return errors.New("invalid geosite domain entry")
				}
			} else {
				ip, ok := netip.AddrFromSlice(raw)
				if !ok || ip.Is4In6() || second > uint64(ip.BitLen()) {
					return errors.New("invalid geoip prefix entry")
				}
			}
			return nil
		})
		if err != nil {
			return "", fmt.Errorf("%s %s: %w", kind, code, err)
		}
		if n == 0 {
			return "", fmt.Errorf("%s %s: empty group", kind, code)
		}
		names = append(names, code)
	}
	sort.Strings(names)
	return strings.Join(names, ", "), nil
}

func parseGeoSite(data []byte, attr string, limit int) (*geoDomainSet, error) {
	s := &geoDomainSet{exact: make(map[string]struct{}), suffix: make(map[string]struct{})}
	count := 0
	err := scanGeoProto(data, func(field int, wire uint64, entry []byte, _ uint64) error {
		if field != 2 {
			return nil
		}
		if wire != 2 {
			return errors.New("invalid geosite domain")
		}
		var typ uint64
		var value string
		hasAttr := false
		if err := scanGeoProto(entry, func(f int, w uint64, d []byte, v uint64) error {
			switch f {
			case 1:
				if w != 0 {
					return errors.New("invalid geosite domain type")
				}
				typ = v
			case 2:
				if w != 2 {
					return errors.New("invalid geosite domain value")
				}
				value = string(d)
			case 3:
				if w != 2 {
					return errors.New("invalid geosite attribute")
				}
				return scanGeoProto(d, func(af int, aw uint64, ad []byte, _ uint64) error {
					if af == 1 {
						if aw != 2 {
							return errors.New("invalid geosite attribute key")
						}
						if strings.EqualFold(string(ad), attr) {
							hasAttr = true
						}
					}
					return nil
				})
			}
			return nil
		}); err != nil {
			return err
		}
		if attr != "" && !hasAttr {
			return nil
		}
		count++
		if count > min(500000, limit) || len(value) == 0 || len(value) > 2048 {
			return errors.New("invalid or oversized geosite group")
		}
		switch typ {
		case 0:
			s.plain = append(s.plain, strings.ToLower(value))
		case 1:
			if len(s.regex) >= 2048 {
				return errors.New("too many geosite regexes")
			}
			re, err := regexp.Compile(value)
			if err != nil {
				return fmt.Errorf("invalid geosite regex: %w", err)
			}
			s.regex = append(s.regex, re)
		case 2, 3:
			d := normalizedDomain(value)
			if !validRuleDomain(d) {
				return errors.New("invalid geosite domain")
			}
			if typ == 2 {
				s.suffix[d] = struct{}{}
			} else {
				s.exact[d] = struct{}{}
			}
		default:
			return errors.New("unknown geosite domain type")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if count == 0 {
		return nil, errors.New("geosite group or attribute has no domains")
	}
	return s, nil
}
func parseGeoIP(data []byte, limit int) (*geoIPSet, error) {
	s := &geoIPSet{prefixes: make(map[netip.Prefix]struct{})}
	var b4 [33]bool
	var b6 [129]bool
	err := scanGeoProto(data, func(field int, wire uint64, entry []byte, value uint64) error {
		if field == 3 {
			if wire != 0 || value > 1 {
				return errors.New("invalid geoip inverse flag")
			}
			s.inverse = value != 0
			return nil
		}
		if field != 2 {
			return nil
		}
		if wire != 2 {
			return errors.New("invalid geoip CIDR")
		}
		var raw []byte
		var bits uint64
		if err := scanGeoProto(entry, func(f int, w uint64, d []byte, v uint64) error {
			switch f {
			case 1:
				if w != 2 {
					return errors.New("invalid geoip address wire type")
				}
				raw = d
			case 2:
				if w != 0 {
					return errors.New("invalid geoip prefix wire type")
				}
				bits = v
			}
			return nil
		}); err != nil {
			return err
		}
		ip, ok := netip.AddrFromSlice(raw)
		if !ok || ip.Is4In6() || bits > uint64(ip.BitLen()) {
			return errors.New("invalid geoip prefix")
		}
		prefix := netip.PrefixFrom(ip, int(bits)).Masked()
		if _, duplicate := s.prefixes[prefix]; !duplicate && len(s.prefixes) >= limit {
			return errors.New("geoip group or total index too large")
		}
		s.prefixes[prefix] = struct{}{}
		if ip.Is4() {
			b4[bits] = true
		} else {
			b6[bits] = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(s.prefixes) == 0 {
		return nil, errors.New("empty geoip group")
	}
	for n, yes := range b4 {
		if yes {
			s.bits4 = append(s.bits4, n)
		}
	}
	for n, yes := range b6 {
		if yes {
			s.bits6 = append(s.bits6, n)
		}
	}
	return s, nil
}

func compileRoutingRules(text, sitePath, ipPath string) ([]routingRule, error) {
	rules, err := parseRoutingRules(text)
	if err != nil {
		return nil, err
	}
	var sites, ips map[string][]byte
	totalEntries := 0
	siteSets := make(map[string]*geoDomainSet)
	ipSets := make(map[string]*geoIPSet)
	for i := range rules {
		r := &rules[i]
		switch r.kind {
		case "GEOSITE":
			if sites == nil {
				sites, err = geoGroups(sitePath)
				if err != nil {
					return nil, fmt.Errorf("GEOSITE: %w", err)
				}
			}
			if set := siteSets[r.domain]; set != nil {
				r.site = set
				continue
			}
			code, attr, _ := strings.Cut(r.domain, "@")
			data := sites[code]
			if data == nil {
				return nil, fmt.Errorf("GEOSITE group %q not found in database", code)
			}
			if len(siteSets)+len(ipSets) >= maxGeoGroups {
				return nil, errors.New("at most 32 distinct geodata groups per configuration")
			}
			r.site, err = parseGeoSite(data, attr, maxGeoEntries-totalEntries)
			if err != nil {
				return nil, fmt.Errorf("GEOSITE %s: %w", r.domain, err)
			}
			siteSets[r.domain] = r.site
			totalEntries += len(r.site.exact) + len(r.site.suffix) + len(r.site.plain) + len(r.site.regex)
		case "GEOIP":
			if ips == nil {
				ips, err = geoGroups(ipPath)
				if err != nil {
					return nil, fmt.Errorf("GEOIP: %w", err)
				}
			}
			if set := ipSets[r.domain]; set != nil {
				r.geoIP = set
				continue
			}
			data := ips[r.domain]
			if data == nil {
				return nil, fmt.Errorf("GEOIP group %q not found in database", r.domain)
			}
			if len(siteSets)+len(ipSets) >= maxGeoGroups {
				return nil, errors.New("at most 32 distinct geodata groups per configuration")
			}
			r.geoIP, err = parseGeoIP(data, maxGeoEntries-totalEntries)
			if err != nil {
				return nil, fmt.Errorf("GEOIP %s: %w", r.domain, err)
			}
			ipSets[r.domain] = r.geoIP
			totalEntries += len(r.geoIP.prefixes)
		}
		if totalEntries > maxGeoEntries {
			return nil, errors.New("selected geodata rules exceed one million entries")
		}
	}
	return rules, nil
}

// ValidateRoutingRulesWithGeo verifies syntax and every referenced database group.
func ValidateRoutingRulesWithGeo(text, sitePath, ipPath string) error {
	_, err := compileRoutingRules(text, sitePath, ipPath)
	return err
}
