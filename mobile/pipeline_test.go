package mobile

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/Diniboy1123/usque/internal"
)

func TestControllerStopBeforeStart(t *testing.T) {
	c := NewTunnelController()
	c.Stop()
	c.Stop()
	if err := c.StartSocksAsync("", "127.0.0.1:1080", "", "", 1280, false, false, nil); err == nil {
		t.Fatal("retired controller started")
	}
	if c.GetStatus() != "idle" {
		t.Fatal(c.GetStatus())
	}
}
func TestUpstreamDomainIsSentToSOCKS(t *testing.T) {
	req, err := buildHostConnectReq("example.org:1080")
	if err != nil || req[3] != 3 || string(req[5:len(req)-2]) != "example.org" {
		t.Fatalf("%x %v", req, err)
	}
	if _, err := buildHostConnectReq("example.org:0"); err == nil {
		t.Fatal("bad port")
	}
}
func TestUDPFlowReusesAssociation(t *testing.T) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = echo.Close() }()
	ports := make(chan int, 3)
	go func() {
		b := make([]byte, 1024)
		for {
			n, a, e := echo.ReadFromUDP(b)
			if e != nil {
				return
			}
			ports <- a.Port
			_, _ = echo.WriteToUDP(b[:n], a)
		}
	}()
	// Pick an available local TCP port, then let the SOCKS server bind both protocols.
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	server, err := internal.NewSOCKS5Server(internal.SOCKS5Config{
		Addr: addr, DialTCP: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
		ListenUDP: func(ctx context.Context, network string) (net.PacketConn, error) {
			return (&net.ListenConfig{}).ListenPacket(ctx, network, "127.0.0.1:0")
		},
		UDPTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Start() }()
	defer func() {
		_ = server.Close()
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, net.ErrClosed) {
				t.Errorf("unexpected SOCKS stop error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("SOCKS did not stop")
		}
	}()
	select {
	case <-server.Ready():
	case err := <-done:
		t.Fatalf("SOCKS failed: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("SOCKS not ready")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, b := net.Pipe()
	defer func() { _ = a.Close() }()
	defer func() { _ = b.Close() }()
	relayDone := make(chan struct{})
	dst := netip.MustParseAddrPort(echo.LocalAddr().String())
	go func() { defer close(relayDone); relayUDPFlow(ctx, b, addr, dst) }()
	_ = a.SetDeadline(time.Now().Add(5 * time.Second))
	for i := 0; i < 3; i++ {
		if _, err := a.Write([]byte{byte(i), 1, 2}); err != nil {
			t.Fatal(err)
		}
		v := make([]byte, 3)
		if _, err := io.ReadFull(a, v); err != nil || v[0] != byte(i) {
			t.Fatalf("UDP reply %v %v", v, err)
		}
	}
	first := <-ports
	second, third := <-ports, <-ports
	if second != first || third != first {
		t.Fatal("association source port changed")
	}
	cancel()
	select {
	case <-relayDone:
	case <-time.After(time.Second):
		t.Fatal("UDP flow not retired")
	}
}

func TestBootstrapDNSSelectsResponseNotSocket(t *testing.T) {
	slow, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = slow.Close() }()
	fast, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fast.Close() }()
	go func() {
		buf := make([]byte, 512)
		n, peer, e := fast.ReadFromUDP(buf)
		if e == nil {
			buf[2] |= 0x80
			_, _ = fast.WriteToUDP(buf[:n], peer)
		}
	}()
	q := make([]byte, 12)
	q[0] = 0x12
	q[1] = 0x34
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	r, err := raceDNS(ctx, "udp", []string{slow.LocalAddr().String(), fast.LocalAddr().String()}, q)
	if err != nil || len(r) != 12 || r[2]&0x80 == 0 {
		t.Fatalf("DNS race: %x %v", r, err)
	}
}
