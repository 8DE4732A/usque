package mobile

// Tun2Socks bridges an Android VpnService TUN fd to an upstream SOCKS5 proxy.
//
// Two modes:
//
//  1. Direct (upstreamSocks5 == ""):
//     Android traffic → tun2socks → usque SOCKS5 (127.0.0.1:1080) → WARP → Internet
//
//  2. Two-hop (upstreamSocks5 != ""):
//     Android traffic → tun2socks → usque SOCKS5 (127.0.0.1:1080) → WARP → upstream SOCKS5 → Internet
//     Each flow: CONNECT to usque, then CONNECT-through to upstream, then CONNECT to final dst.
//
// In both cases tun2socks dials 127.0.0.1 (loopback) first, which never enters
// the VPN TUN device, so no protect() call is required.

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	gvbuffer "gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Tun2SocksController owns exactly one detached fd / forwarding session.
type Tun2SocksController struct {
	mu                      sync.Mutex
	ctx                     context.Context
	cancel                  context.CancelFunc
	done                    chan struct{}
	started, stopped        bool
	dev                     *fdTunDevice
	failure                 string
	tx, rx, drops, udpFlows atomic.Int64
}

func NewTun2SocksController() *Tun2SocksController {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	close(done)
	return &Tun2SocksController{ctx: ctx, cancel: cancel, done: done}
}
func (c *Tun2SocksController) GetError() string { c.mu.Lock(); defer c.mu.Unlock(); return c.failure }
func (c *Tun2SocksController) GetStatsJson() string {
	b, _ := json.Marshal(map[string]int64{"txBytes": c.tx.Load(), "rxBytes": c.rx.Load(), "droppedPackets": c.drops.Load(), "udpFlows": c.udpFlows.Load()})
	return string(b)
}

func (c *Tun2SocksController) StartFull(tunFd int, localIPv4, localIPv6, dnsAddrs, firstHop, upstreamSocks5 string, mtu int) error {
	return c.startFull(tunFd, localIPv4, localIPv6, dnsAddrs, firstHop, upstreamSocks5, mtu, nil, false)
}

// StartFullRules shares the SOCKS session's rule router and DNS mapping. The
// SOCKS server owns upstream chaining, so the TUN bridge never double-chains.
func (c *Tun2SocksController) StartFullRules(tunFd int, localIPv4, localIPv6, dnsAddrs, firstHop string, mtu int, core *TunnelController) error {
	var router *ruleRouter
	if core != nil {
		core.mu.Lock()
		router = core.rules
		core.mu.Unlock()
	}
	return c.startFull(tunFd, localIPv4, localIPv6, dnsAddrs, firstHop, "", mtu, router, true)
}

func (c *Tun2SocksController) startFull(tunFd int, localIPv4, localIPv6, dnsAddrs, firstHop, upstreamSocks5 string, mtu int, router *ruleRouter, requireRules bool) (err error) {
	dev, err := newFdTunDevice(tunFd, mtu)
	if err != nil {
		return err
	}
	c.mu.Lock()
	if c.started || c.stopped {
		c.mu.Unlock()
		_ = dev.Close()
		return errors.New("tun2socks already started or stopped")
	}
	c.started = true
	c.dev = dev
	c.done = make(chan struct{})
	done := c.done
	c.mu.Unlock()
	defer func() {
		if err != nil {
			_ = dev.Close()
			c.mu.Lock()
			c.failure = err.Error()
			c.mu.Unlock()
			close(done)
		}
	}()
	if requireRules && router == nil {
		return errors.New("rule SOCKS controller is not ready")
	}
	if mtu < 1280 {
		return errors.New("invalid MTU")
	}
	var addresses []netip.Addr
	for _, v := range []string{localIPv4, localIPv6} {
		if v == "" {
			continue
		}
		a, e := netip.ParseAddr(v)
		if e != nil {
			return e
		}
		addresses = append(addresses, a)
	}
	if len(addresses) == 0 {
		return errors.New("local address required")
	}
	first, e := netip.ParseAddrPort(firstHop)
	if e != nil || !first.Addr().IsLoopback() || first.Port() == 0 {
		return errors.New("firstHop must be numeric loopback with nonzero port")
	}
	if upstreamSocks5 != "" {
		if _, e := buildHostConnectReq(upstreamSocks5); e != nil {
			return e
		}
	}
	gStack, ep, err := newGvisorStack(addresses, mtu, &c.drops)
	if err != nil {
		return err
	}
	if c.ctx.Err() != nil {
		ep.Close()
		gStack.Destroy()
		return context.Canceled
	}
	go func() {
		err := c.pumpTunFull(dev, ep, gStack, firstHop, upstreamSocks5, mtu, router)
		c.cancel()
		_ = dev.Close()
		ep.Close()
		gStack.Destroy()
		if err != nil {
			c.mu.Lock()
			if !c.stopped {
				c.failure = err.Error()
			}
			c.mu.Unlock()
		}
		close(done)
	}()
	return nil
}

func (c *Tun2SocksController) Stop() {
	c.mu.Lock()
	c.stopped = true
	c.cancel()
	dev, done := c.dev, c.done
	c.mu.Unlock()
	if dev != nil {
		_ = dev.Close()
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		log.Println("Tun2SocksController.Stop: timed out")
	}
}

func (c *Tun2SocksController) GetRunning() bool {
	c.mu.Lock()
	done := c.done
	c.mu.Unlock()
	select {
	case <-done:
		return false
	default:
		return true
	}
}

func (c *Tun2SocksController) WaitUntilStopped() {
	c.mu.Lock()
	done := c.done
	c.mu.Unlock()
	<-done
}

// ────────────────────────────────────────────────────────────────────────────
// Core pump
// ────────────────────────────────────────────────────────────────────────────

func (c *Tun2SocksController) pumpTunFull(fdDev *fdTunDevice, ep *countedEndpoint, gStack *stack.Stack, firstHop, upstreamSocks5 string, mtu int, router *ruleRouter) error {
	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()
	var flows sync.WaitGroup
	var flowMu sync.Mutex
	stopping := false
	tcpSlots := make(chan struct{}, 1024)
	udpSlots := make(chan struct{}, 512)
	tcpFwd := tcp.NewForwarder(gStack, 0, 1024, func(r *tcp.ForwarderRequest) {
		flowMu.Lock()
		defer flowMu.Unlock()
		if stopping {
			r.Complete(true)
			return
		}
		select {
		case tcpSlots <- struct{}{}:
		default:
			r.Complete(true)
			c.drops.Add(1)
			return
		}
		flows.Add(1)
		go func() {
			defer flows.Done()
			defer func() { <-tcpSlots }()
			handleTCPRequest(ctx, r, firstHop, upstreamSocks5, router)
		}()
	})
	gStack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
	udpFwd := udp.NewForwarder(gStack, func(r *udp.ForwarderRequest) bool {
		flowMu.Lock()
		defer flowMu.Unlock()
		if stopping {
			return false
		}
		select {
		case udpSlots <- struct{}{}:
		default:
			c.drops.Add(1)
			return false
		}
		flows.Add(1)
		c.udpFlows.Add(1)
		go func() {
			defer flows.Done()
			defer func() { <-udpSlots; c.udpFlows.Add(-1) }()
			handleUDPRequest(ctx, r, firstHop, upstreamSocks5, router)
		}()
		return true
	})
	gStack.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)
	readDone := make(chan struct{})
	errs := make(chan error, 1)
	go func() {
		defer close(readDone)
		buf := make([]byte, mtu+4)
		for ctx.Err() == nil {
			n, err := fdDev.ReadPacket(buf)
			if err != nil {
				if ctx.Err() == nil {
					errs <- err
				}
				cancel()
				return
			}
			if n <= 0 {
				continue
			}
			var proto tcpip.NetworkProtocolNumber
			switch buf[0] >> 4 {
			case 4:
				proto = header.IPv4ProtocolNumber
			case 6:
				proto = header.IPv6ProtocolNumber
			default:
				c.drops.Add(1)
				continue
			}
			pkt := append([]byte(nil), buf[:n]...)
			pb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: gvbuffer.MakeWithData(pkt)})
			ep.InjectInbound(proto, pb)
			pb.DecRef()
			c.tx.Add(int64(n))
		}
	}()
	stop := context.AfterFunc(ctx, func() { _ = fdDev.Close() })
	defer stop()
	var result error
	for ctx.Err() == nil {
		pkt := ep.ReadContext(ctx)
		if pkt == nil {
			break
		}
		buf := pkt.ToBuffer()
		data := buf.Flatten()
		err := fdDev.WritePacket(data)
		if err == nil {
			c.rx.Add(int64(len(data)))
		}
		buf.Release()
		pkt.DecRef()
		if err != nil {
			result = err
			break
		}
	}
	cancel()
	_ = fdDev.Close()
	<-readDone
	// No more inbound dispatch after the reader exits. Close gVisor endpoints
	// before joining flow handlers; their context also closes SOCKS sockets.
	flowMu.Lock()
	stopping = true
	flowMu.Unlock()
	gStack.Close()
	flows.Wait()
	select {
	case e := <-errs:
		if result == nil {
			result = e
		}
	default:
	}
	if c.ctx.Err() != nil {
		return nil
	}
	return result
}

// ────────────────────────────────────────────────────────────────────────────
// TCP / UDP handlers
// ────────────────────────────────────────────────────────────────────────────

func handleTCPRequest(ctx context.Context, r *tcp.ForwarderRequest, firstHop, upstreamSocks5 string, router *ruleRouter) {
	dst := forwarderReqDst(r)

	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	defer ep.Close()

	inConn := gonet.NewTCPConn(&wq, ep)
	defer func() { _ = inConn.Close() }()
	stopIn := context.AfterFunc(ctx, func() { _ = inConn.Close() })
	defer stopIn()

	if router != nil && dst.Port() == 53 {
		_ = router.serveDNSStream(ctx, inConn)
		return
	}
	upConn, err := dialTCP(ctx, firstHop, upstreamSocks5, dst)
	if err != nil {
		logf("tun2socks: dial %s: %v", dst, err)
		return
	}
	defer func() { _ = upConn.Close() }()
	stopUp := context.AfterFunc(ctx, func() { _ = upConn.Close() })
	defer stopUp()

	relayTCP(inConn, upConn)
}

func handleUDPRequest(ctx context.Context, r *udp.ForwarderRequest, firstHop, upstreamSocks5 string, router *ruleRouter) {
	dst := forwarderReqDstUDP(r)
	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		return
	}
	defer ep.Close()
	udpConn := gonet.NewUDPConn(&wq, ep)
	defer func() { _ = udpConn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = udpConn.Close() })
	defer stop()
	if router != nil && dst.Port() == 53 {
		router.serveDNSDatagrams(ctx, udpConn)
		return
	}
	if upstreamSocks5 != "" {
		// SOCKS5 CONNECT only carries TCP. DNS has a standard TCP framing;
		// arbitrary UDP does not. Do not deliver UDP payloads to TCP services.
		if dst.Port() != 53 {
			return
		}
		buf := make([]byte, 65535)
		for ctx.Err() == nil {
			_ = udpConn.SetReadDeadline(time.Now().Add(60 * time.Second))
			n, _, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			reply, err := sendUDPviaTCP(ctx, firstHop, upstreamSocks5, dst, buf[:n])
			if err != nil {
				continue
			}
			if _, err = udpConn.Write(reply); err != nil {
				return
			}
		}
		return
	}
	relayUDPFlow(ctx, udpConn, firstHop, dst)
}

const udpFlowIdle = 60 * time.Second

// Open one association per gVisor flow; declare the local UDP port before
// sending so the SOCKS listener can distinguish concurrent loopback clients.
func openUDPAssociation(ctx context.Context, firstHop string) (net.Conn, *net.UDPConn, *net.UDPAddr, error) {
	first, err := netip.ParseAddrPort(firstHop)
	if err != nil || !first.Addr().IsLoopback() {
		return nil, nil, nil, errors.New("invalid SOCKS UDP first hop")
	}
	ctrl, err := (&net.Dialer{}).DialContext(ctx, "tcp", firstHop)
	if err != nil {
		return nil, nil, nil, err
	}
	success := false
	defer func() {
		if !success {
			_ = ctrl.Close()
		}
	}()
	stop := context.AfterFunc(ctx, func() { _ = ctrl.Close() })
	defer stop()
	_ = ctrl.SetDeadline(time.Now().Add(10 * time.Second))
	uc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(first.Addr(), 0)))
	if err != nil {
		return nil, nil, nil, err
	}
	defer func() {
		if !success {
			_ = uc.Close()
		}
	}()
	if _, err = ctrl.Write([]byte{5, 1, 0}); err != nil {
		return nil, nil, nil, err
	}
	var greeting [2]byte
	if _, err = io.ReadFull(ctrl, greeting[:]); err != nil {
		return nil, nil, nil, err
	}
	if greeting != [2]byte{5, 0} {
		return nil, nil, nil, errors.New("SOCKS UDP auth rejected")
	}
	req := buildConnectReq(uc.LocalAddr().(*net.UDPAddr).AddrPort())
	req[1] = 3
	if _, err = ctrl.Write(req); err != nil {
		return nil, nil, nil, err
	}
	var hdr [4]byte
	if _, err = io.ReadFull(ctrl, hdr[:]); err != nil {
		return nil, nil, nil, err
	}
	if hdr[0] != 5 || hdr[1] != 0 || hdr[2] != 0 {
		return nil, nil, nil, errors.New("SOCKS UDP associate rejected")
	}
	addr, err := readSocks5AddrPort(ctrl, hdr[3])
	if err != nil {
		return nil, nil, nil, err
	}
	ap, err := netip.ParseAddrPort(addr)
	if err != nil || !ap.Addr().IsLoopback() || ap.Port() == 0 {
		return nil, nil, nil, errors.New("non-loopback SOCKS UDP relay")
	}
	_ = ctrl.SetDeadline(time.Time{})
	success = true
	return ctrl, uc, net.UDPAddrFromAddrPort(ap), nil
}

func relayUDPFlow(ctx context.Context, local net.Conn, firstHop string, dst netip.AddrPort) {
	ctrl, uc, relay, err := openUDPAssociation(ctx, firstHop)
	if err != nil {
		return
	}
	defer func() { _ = ctrl.Close() }()
	defer func() { _ = uc.Close() }()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = ctrl.Close(); _ = uc.Close(); _ = local.Close() })
	defer stop()
	touch := func() {
		deadline := time.Now().Add(udpFlowIdle)
		_ = local.SetReadDeadline(deadline)
		_ = uc.SetReadDeadline(deadline)
	}
	touch()
	var wg sync.WaitGroup
	wg.Add(2)
	// The association must be retired if its TCP control connection disappears.
	go func() { defer wg.Done(); defer cancel(); _, _ = io.Copy(io.Discard, ctrl) }()
	go func() {
		defer wg.Done()
		defer cancel()
		buf := make([]byte, 65535+22)
		for ctx.Err() == nil {
			n, source, err := uc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if source.AddrPort() != relay.AddrPort() {
				continue
			}
			if !validUDPFrameFrom(buf[:n], dst) {
				continue
			}
			payload, err := stripUDPFrame(buf[:n])
			if err != nil {
				continue
			}
			touch()
			if _, err = local.Write(payload); err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 65535)
	for ctx.Err() == nil {
		n, err := local.Read(buf)
		if err != nil {
			break
		}
		touch()
		if _, err = uc.WriteToUDP(buildUDPFrame(dst, buf[:n]), relay); err != nil {
			break
		}
	}
	cancel()
	wg.Wait()
}

func validUDPFrameFrom(b []byte, dst netip.AddrPort) bool {
	if len(b) < 4 || b[0] != 0 || b[1] != 0 || b[2] != 0 {
		return false
	}
	switch b[3] {
	case 1:
		if len(b) < 10 {
			return false
		}
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[4:8])), binary.BigEndian.Uint16(b[8:10])) == dst
	case 4:
		if len(b) < 22 {
			return false
		}
		return netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[4:20])).Unmap(), binary.BigEndian.Uint16(b[20:22])) == netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	default:
		return false
	}
}

// ────────────────────────────────────────────────────────────────────────────
// Dial helpers: single-hop and two-hop SOCKS5
// ────────────────────────────────────────────────────────────────────────────

// dialTCP opens a TCP connection to dst through the proxy chain.
//
//   - No upstream: dial firstHop, SOCKS5 CONNECT to dst.
//   - With upstream: dial firstHop, SOCKS5 CONNECT to upstreamSocks5,
//     then SOCKS5 CONNECT again to dst over that tunnel connection.
func dialTCP(ctx context.Context, firstHop, upstreamSocks5 string, dst netip.AddrPort) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", firstHop)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", firstHop, err)
	}

	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if upstreamSocks5 != "" {
		// Pass a domain to the SOCKS server rather than resolve it outside the tunnel.
		req, err := buildHostConnectReq(upstreamSocks5)
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("parse upstreamSocks5: %w", err)
		}
		if err := socks5ConnectRequest(conn, req); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("CONNECT to upstream %s: %w", upstreamSocks5, err)
		}
	}

	// Final hop: CONNECT to the actual destination.
	if err := socks5Connect(conn, dst); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("CONNECT to %s: %w", dst, err)
	}
	return conn, nil
}

// sendUDPviaTCP sends a UDP payload over a TCP SOCKS5 CONNECT tunnel.
// Used in two-hop mode where the upstream's UDP ASSOCIATE relay address is
// unreachable from the client side. The payload is framed as DNS-over-TCP
// (2-byte length prefix). Other UDP is explicitly unsupported.
func sendUDPviaTCP(ctx context.Context, firstHop, upstreamSocks5 string, dst netip.AddrPort, payload []byte) ([]byte, error) {
	conn, err := dialTCP(ctx, firstHop, upstreamSocks5, dst)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// DNS-over-TCP: prefix with 2-byte big-endian length.
	if dst.Port() == 53 {
		lenBuf := [2]byte{byte(len(payload) >> 8), byte(len(payload))}
		if _, err := conn.Write(lenBuf[:]); err != nil {
			return nil, err
		}
		if _, err := conn.Write(payload); err != nil {
			return nil, err
		}
		// Read 2-byte length prefix of the response.
		var respLen [2]byte
		if _, err := io.ReadFull(conn, respLen[:]); err != nil {
			return nil, err
		}
		n := int(respLen[0])<<8 | int(respLen[1])
		resp := make([]byte, n)
		if _, err := io.ReadFull(conn, resp); err != nil {
			return nil, err
		}
		return resp, nil
	}

	return nil, errors.New("non-DNS UDP is unsupported with two SOCKS hops")
}

func parseAddrPort(hostport string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(hostport)
	if err == nil {
		if ap.Port() == 0 {
			return netip.AddrPort{}, fmt.Errorf("invalid port in %q", hostport)
		}
		return ap, nil
	}
	host, portStr, e := net.SplitHostPort(hostport)
	if e != nil {
		return netip.AddrPort{}, fmt.Errorf("parse %q: %w", hostport, e)
	}
	port, e := strconv.ParseUint(portStr, 10, 16)
	if e != nil || port == 0 {
		return netip.AddrPort{}, fmt.Errorf("invalid port in %q", hostport)
	}
	ips, e := net.LookupHost(host)
	if e != nil {
		return netip.AddrPort{}, fmt.Errorf("resolve %q: %w", host, e)
	}
	for _, addr := range ips {
		if ip, e := netip.ParseAddr(addr); e == nil {
			return netip.AddrPortFrom(ip, uint16(port)), nil
		}
	}
	return netip.AddrPort{}, fmt.Errorf("resolve %q: no IP addresses", host)
}

// ────────────────────────────────────────────────────────────────────────────
// gvisor stack + channel endpoint
// ────────────────────────────────────────────────────────────────────────────

type countedEndpoint struct {
	*channel.Endpoint
	drops *atomic.Int64
}

func (e *countedEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	n, err := e.Endpoint.WritePackets(pkts)
	if d := len(pkts.AsSlice()) - n; d > 0 {
		e.drops.Add(int64(d))
	}
	return n, err
}

func newGvisorStack(localAddrs []netip.Addr, mtu int, drops *atomic.Int64) (*stack.Stack, *countedEndpoint, error) {
	ep := &countedEndpoint{Endpoint: channel.New(256, uint32(mtu), ""), drops: drops}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})

	success := false
	defer func() {
		if !success {
			ep.Close()
			s.Destroy()
		}
	}()
	const nicID = tcpip.NICID(1)
	if err := s.CreateNIC(nicID, ep); err != nil {
		return nil, nil, fmt.Errorf("CreateNIC: %v", err)
	}

	for _, addr := range localAddrs {
		var proto tcpip.NetworkProtocolNumber
		var tcpipAddr tcpip.Address
		if addr.Is4() {
			proto = ipv4.ProtocolNumber
			a4 := addr.As4()
			tcpipAddr = tcpip.AddrFrom4(a4)
		} else {
			proto = ipv6.ProtocolNumber
			a16 := addr.As16()
			tcpipAddr = tcpip.AddrFrom16(a16)
		}
		if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
			Protocol:          proto,
			AddressWithPrefix: tcpipAddr.WithPrefix(),
		}, stack.AddressProperties{}); err != nil {
			return nil, nil, fmt.Errorf("AddProtocolAddress %s: %v", addr, err)
		}
	}

	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nicID})
	s.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: nicID})

	// Accept packets destined for any IP (not just our assigned addresses),
	// and allow sending from any source IP (needed for TCP SYN-ACK spoofing).
	if err := s.SetPromiscuousMode(nicID, true); err != nil {
		return nil, nil, fmt.Errorf("SetPromiscuousMode: %v", err)
	}
	if err := s.SetSpoofing(nicID, true); err != nil {
		return nil, nil, fmt.Errorf("SetSpoofing: %v", err)
	}

	success = true
	return s, ep, nil
}

// ────────────────────────────────────────────────────────────────────────────
// Address helpers
// ────────────────────────────────────────────────────────────────────────────

func forwarderReqDst(r *tcp.ForwarderRequest) netip.AddrPort {
	id := r.ID()
	return netip.AddrPortFrom(tcpipAddrToNetip(id.LocalAddress), id.LocalPort)
}

func forwarderReqDstUDP(r *udp.ForwarderRequest) netip.AddrPort {
	id := r.ID()
	return netip.AddrPortFrom(tcpipAddrToNetip(id.LocalAddress), id.LocalPort)
}

func tcpipAddrToNetip(addr tcpip.Address) netip.Addr {
	if addr.Len() == 4 {
		return netip.AddrFrom4(addr.As4())
	}
	return netip.AddrFrom16(addr.As16())
}

// ────────────────────────────────────────────────────────────────────────────
// SOCKS5 protocol helpers
// ────────────────────────────────────────────────────────────────────────────

func socks5Connect(conn net.Conn, dst netip.AddrPort) error {
	return socks5ConnectRequest(conn, buildConnectReq(dst))
}
func socks5ConnectRequest(conn net.Conn, req []byte) error {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return err
	}
	if resp[0] != 5 || resp[1] != 0x00 {
		return fmt.Errorf("socks5: server chose auth %d", resp[1])
	}
	if _, err := conn.Write(req); err != nil {
		return err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return err
	}
	if hdr[0] != 5 || hdr[1] != 0x00 || hdr[2] != 0 {
		return fmt.Errorf("socks5: CONNECT rejected REP=%d", hdr[1])
	}
	return drainAddrPort(conn, hdr[3])
}

func buildHostConnectReq(hostport string) ([]byte, error) {
	if ap, e := netip.ParseAddrPort(hostport); e == nil && ap.Port() != 0 {
		return buildConnectReq(ap), nil
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	p, e := strconv.ParseUint(port, 10, 16)
	if e != nil || p == 0 || host == "" || len(host) > 255 {
		return nil, errors.New("invalid upstream proxy address")
	}
	for _, r := range host {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '.' && r != '-' {
			return nil, errors.New("invalid upstream proxy host")
		}
	}
	req := append([]byte{5, 1, 0, 3, byte(len(host))}, []byte(host)...)
	return append(req, byte(p>>8), byte(p)), nil
}
func buildConnectReq(dst netip.AddrPort) []byte {
	buf := []byte{0x05, 0x01, 0x00}
	if dst.Addr().Is4() {
		ip := dst.Addr().As4()
		buf = append(buf, 0x01)
		buf = append(buf, ip[:]...)
	} else {
		ip := dst.Addr().As16()
		buf = append(buf, 0x04)
		buf = append(buf, ip[:]...)
	}
	p := dst.Port()
	return append(buf, byte(p>>8), byte(p))
}

func drainAddrPort(conn net.Conn, atyp byte) error {
	switch atyp {
	case 0x01:
		_, err := io.ReadFull(conn, make([]byte, 4+2))
		return err
	case 0x04:
		_, err := io.ReadFull(conn, make([]byte, 16+2))
		return err
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			return err
		}
		_, err := io.ReadFull(conn, make([]byte, int(lb[0])+2))
		return err
	default:
		return fmt.Errorf("socks5: unexpected ATYP %d", atyp)
	}
}

func readSocks5AddrPort(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case 0x01:
		b := make([]byte, 6)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return fmt.Sprintf("%d.%d.%d.%d:%d", b[0], b[1], b[2], b[3],
			binary.BigEndian.Uint16(b[4:6])), nil
	case 0x04:
		b := make([]byte, 18)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		ip := net.IP(b[:16])
		port := binary.BigEndian.Uint16(b[16:18])
		return fmt.Sprintf("[%s]:%d", ip, port), nil
	default:
		return "", fmt.Errorf("socks5: unexpected ATYP %d in ASSOCIATE reply", atyp)
	}
}

func buildUDPFrame(dst netip.AddrPort, payload []byte) []byte {
	buf := []byte{0x00, 0x00, 0x00}
	if dst.Addr().Is4() {
		ip := dst.Addr().As4()
		buf = append(buf, 0x01)
		buf = append(buf, ip[:]...)
	} else {
		ip := dst.Addr().As16()
		buf = append(buf, 0x04)
		buf = append(buf, ip[:]...)
	}
	p := dst.Port()
	buf = append(buf, byte(p>>8), byte(p))
	return append(buf, payload...)
}

func stripUDPFrame(b []byte) ([]byte, error) {
	if len(b) < 4 {
		return nil, fmt.Errorf("socks5 udp reply too short")
	}
	switch b[3] {
	case 0x01:
		if len(b) < 10 {
			return nil, fmt.Errorf("socks5 udp reply truncated (ipv4)")
		}
		return b[10:], nil
	case 0x04:
		if len(b) < 22 {
			return nil, fmt.Errorf("socks5 udp reply truncated (ipv6)")
		}
		return b[22:], nil
	case 0x03:
		if len(b) < 5 {
			return nil, fmt.Errorf("socks5 udp reply truncated (domain)")
		}
		l := int(b[4])
		if len(b) < 5+l+2 {
			return nil, fmt.Errorf("socks5 udp reply truncated (domain data)")
		}
		return b[5+l+2:], nil
	default:
		return nil, fmt.Errorf("socks5 udp unknown ATYP %d", b[3])
	}
}

func relayTCP(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	half := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		type halfCloser interface{ CloseWrite() error }
		if hc, ok := dst.(halfCloser); ok {
			_ = hc.CloseWrite()
		}
	}
	go half(b, a)
	half(a, b)
	wg.Wait()
}
