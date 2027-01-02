//go:build linux && !android

package mobile

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/Diniboy1123/usque/internal"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type mappedPacketConn struct {
	net.PacketConn
	target net.Addr
	mu     sync.Mutex
	remote net.Addr
}

func (c *mappedPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	c.remote = addr
	c.mu.Unlock()
	return c.PacketConn.WriteTo(p, c.target)
}
func (c *mappedPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, _, err := c.PacketConn.ReadFrom(b)
	c.mu.Lock()
	a := c.remote
	c.mu.Unlock()
	return n, a, err
}

func checksum(p []byte) uint16 {
	var sum uint32
	for len(p) > 1 {
		sum += uint32(binary.BigEndian.Uint16(p))
		p = p[2:]
	}
	if len(p) > 0 {
		sum += uint32(p[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
func udpPacket(src, dst netip.Addr, sourcePort, destPort uint16, p []byte) []byte {
	u := make([]byte, 8+len(p))
	binary.BigEndian.PutUint16(u[0:2], sourcePort)
	binary.BigEndian.PutUint16(u[2:4], destPort)
	binary.BigEndian.PutUint16(u[4:6], uint16(len(u)))
	copy(u[8:], p)
	if src.Is4() {
		ip := make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(u)))
		ip[8] = 64
		ip[9] = 17
		copy(ip[12:16], src.AsSlice())
		copy(ip[16:20], dst.AsSlice())
		binary.BigEndian.PutUint16(ip[10:12], checksum(ip))
		return append(ip, u...)
	}
	pseudo := append(append([]byte{}, src.AsSlice()...), dst.AsSlice()...)
	var lens [8]byte
	binary.BigEndian.PutUint32(lens[:4], uint32(len(u)))
	lens[7] = 17
	pseudo = append(pseudo, lens[:]...)
	pseudo = append(pseudo, u...)
	cs := checksum(pseudo)
	if cs == 0 {
		cs = 0xffff
	}
	binary.BigEndian.PutUint16(u[6:8], cs)
	ip := make([]byte, 40)
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], uint16(len(u)))
	ip[6] = 17
	ip[7] = 64
	copy(ip[8:24], src.AsSlice())
	copy(ip[24:40], dst.AsSlice())
	return append(ip, u...)
}

// Go's asynchronous preemption can interrupt poll(2); retry against
// the original deadline so a signal is not mistaken for lost VPN traffic.
func pollTestPacket(fd int) (int, error) {
	deadline := time.Now().Add(3 * time.Second)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return 0, nil
		}
		n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, max(1, int(left.Milliseconds())))
		if err != unix.EINTR {
			return n, err
		}
	}
}

func TestDNSThroughTUNAndSOCKS(t *testing.T) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = echo.Close() }()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, peer, e := echo.ReadFromUDP(buf)
			if e != nil {
				return
			}
			if n >= 12 {
				buf[2] |= 0x80
			}
			_, _ = echo.WriteToUDP(buf[:n], peer)
		}
	}()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	server, err := internal.NewSOCKS5Server(internal.SOCKS5Config{Addr: addr, DialTCP: func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}, ListenUDP: func(ctx context.Context, network string) (net.PacketConn, error) {
		pc, e := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
		if e != nil {
			return nil, e
		}
		return &mappedPacketConn{PacketConn: pc, target: echo.LocalAddr()}, nil
	}, UDPTimeout: time.Second})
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
		t.Fatalf("server failed: %v", e)
	case <-time.After(2 * time.Second):
		t.Fatal("server not ready")
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fds[1]) }()
	bridge := NewTun2SocksController()
	if err = bridge.StartFull(fds[0], "100.96.0.6", "fd00::6", "1.1.1.1", addr, "", 1280); err != nil {
		t.Fatal(err)
	}
	defer bridge.Stop()
	for _, tc := range []struct {
		src, dst string
		hdr      int
	}{{"100.96.0.6", "1.1.1.1", 20}, {"fd00::6", "2606:4700:4700::1111", 40}} {
		t.Run(tc.dst, func(t *testing.T) {
			for i := 0; i < 3; i++ {
				q := make([]byte, 12)
				q[1] = byte(i)
				packet := udpPacket(netip.MustParseAddr(tc.src), netip.MustParseAddr(tc.dst), 40000, 53, q)
				if _, err := unix.Write(fds[1], packet); err != nil {
					t.Fatal(err)
				}
				ready, err := pollTestPacket(fds[1])
				if err != nil || ready == 0 {
					t.Fatalf("no DNS reply; bridge stats: %s error: %q (%v)", bridge.GetStatsJson(), bridge.GetError(), err)
				}
				buf := make([]byte, 2048)
				n, err := unix.Read(fds[1], buf)
				if err != nil || n < tc.hdr+8+12 {
					t.Fatalf("short DNS response %x (%v)", buf[:max(n, 0)], err)
				}
				p := buf[tc.hdr+8 : n]
				if p[1] != byte(i) || p[2]&0x80 == 0 {
					t.Fatalf("wrong DNS reply %x", p)
				}
			}
		})
	}
}

// The actual single-hop path has a second gVisor netstack behind SOCKS.
// Simulate the MASQUE peer by reading its IP packets and returning DNS replies.
func TestDNSThroughBothNetstacks(t *testing.T) {
	inner, netw, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("100.96.0.6"), netip.MustParseAddr("fd00::6")}, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, 1280)
	if err != nil {
		t.Fatal(err)
	}

	var closeOnce sync.Once
	closeInner := func() { closeOnce.Do(func() { _ = inner.Close() }) }
	defer closeInner()
	remoteDone := make(chan struct{})
	go func() {
		defer close(remoteDone)
		for {
			b := make([]byte, 1280)
			sizes := []int{0}
			_, e := inner.Read([][]byte{b}, sizes, 0)
			if e != nil {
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
			if n < hdr+20 {
				continue
			}
			payload := append([]byte(nil), b[hdr+8:n]...)
			payload[2] |= 0x80
			response := udpPacket(dst, src, binary.BigEndian.Uint16(b[hdr+2:hdr+4]), binary.BigEndian.Uint16(b[hdr:hdr+2]), payload)
			if _, e := inner.Write([][]byte{response}, 0); e != nil {
				return
			}
		}
	}()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	server, err := internal.NewSOCKS5Server(internal.SOCKS5Config{Addr: addr, Resolver: &internal.TunnelDNSResolver{DNSAddrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}, Timeout: time.Second, TunNet: netw}, TunNet: netw, TunUDPAddrs: []netip.Addr{netip.MustParseAddr("100.96.0.6"), netip.MustParseAddr("fd00::6")}, UDPTimeout: time.Second})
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
		closeInner()
		<-remoteDone
	}()
	select {
	case <-server.Ready():
	case e := <-done:
		t.Fatalf("server failed: %v", e)
	case <-time.After(2 * time.Second):
		t.Fatal("server not ready")
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fds[1]) }()
	bridge := NewTun2SocksController()
	if err = bridge.StartFull(fds[0], "100.96.0.6", "fd00::6", "1.1.1.1", addr, "", 1280); err != nil {
		t.Fatal(err)
	}
	defer bridge.Stop()
	for _, tc := range []struct {
		src, dst string
		hdr      int
	}{{"100.96.0.6", "1.1.1.1", 20}, {"fd00::6", "2606:4700:4700::1111", 40}} {
		t.Run(tc.dst, func(t *testing.T) {
			for i := 0; i < 3; i++ {
				q := make([]byte, 12)
				q[1] = byte(i)
				packet := udpPacket(netip.MustParseAddr(tc.src), netip.MustParseAddr(tc.dst), 40000, 53, q)
				if _, err := unix.Write(fds[1], packet); err != nil {
					t.Fatal(err)
				}
				ready, err := pollTestPacket(fds[1])
				if err != nil || ready == 0 {
					t.Fatalf("no DNS reply; bridge stats: %s error: %q (%v)", bridge.GetStatsJson(), bridge.GetError(), err)
				}
				buf := make([]byte, 2048)
				n, err := unix.Read(fds[1], buf)
				if err != nil || n < tc.hdr+20 {
					t.Fatalf("short DNS response %x (%v)", buf[:max(n, 0)], err)
				}
				p := buf[tc.hdr+8 : n]
				if p[1] != byte(i) || p[2]&0x80 == 0 {
					t.Fatalf("wrong DNS reply %x", p)
				}
			}
		})
	}
}
