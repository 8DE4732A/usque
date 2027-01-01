package mobile

import "testing"

func TestParseAddrPort(t *testing.T) {
	for _, value := range []string{"127.0.0.1:1080", "[::1]:1080"} {
		addr, err := parseAddrPort(value)
		if err != nil || addr.Port() != 1080 {
			t.Fatalf("%s: %v %v", value, addr, err)
		}
	}
	for _, value := range []string{"127.0.0.1:0", "localhost:0", "localhost:12x", "localhost:65536", "localhost:-1"} {
		if _, err := parseAddrPort(value); err == nil {
			t.Fatalf("accepted invalid %q", value)
		}
	}
}
