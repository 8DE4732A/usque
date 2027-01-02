package internal

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/txthinking/socks5"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// SOCKS5Config holds listen address, auth, tunnel dialers, and timeouts for [SOCKS5Server].
type SOCKS5Config struct {
	Addr     string
	Username string
	Password string
	Resolver *TunnelDNSResolver
	TunNet   *netstack.Net
	// TunUDPAddrs are the actual addresses assigned to TunNet, not wildcards.
	TunUDPAddrs []netip.Addr
	DialTCP     func(ctx context.Context, network, address string) (net.Conn, error)
	// DialRoutedUDP opens a connected UDP flow for the original target and
	// returns the address to use in SOCKS replies (possibly a fake IP).
	DialRoutedUDP func(ctx context.Context, host string, port uint16) (net.Conn, netip.AddrPort, error)
	// ListenUDP opens an upstream UDP socket for network "udp4" or "udp6". Defaults to TunNet.
	ListenUDP  func(ctx context.Context, network string) (net.PacketConn, error)
	TCPOnly    bool
	TCPTimeout time.Duration // 0 = no deadline on TCP CONNECT relay
	UDPTimeout time.Duration // idle time after which an upstream UDP socket is closed; 0 = never
	Logger     *log.Logger
}

// SOCKS5Server wraps txthinking/socks5 for negotiation and CONNECT; UDP ASSOCIATE is in socks5_udp.go.
// Each instance owns its dialer, accepted connections and readiness.
type SOCKS5Server struct {
	cfg     SOCKS5Config
	server  *socks5.Server
	udp     udpRegistry
	udpConn *net.UDPConn

	lnMu     sync.Mutex
	tcp      net.Listener
	closed   bool
	ctx      context.Context
	cancel   context.CancelFunc
	ready    chan struct{}
	clients  map[*net.TCPConn]struct{}
	clientWG sync.WaitGroup
}

func NewSOCKS5Server(cfg SOCKS5Config) (*SOCKS5Server, error) {
	if cfg.DialTCP == nil && cfg.Resolver == nil {
		return nil, errors.New("socks5: Resolver is required")
	}
	if (cfg.DialTCP == nil || (!cfg.TCPOnly && cfg.ListenUDP == nil && cfg.DialRoutedUDP == nil)) && cfg.TunNet == nil {
		return nil, errors.New("socks5: TunNet is required")
	}
	if !cfg.TCPOnly && cfg.ListenUDP == nil && cfg.DialRoutedUDP == nil {
		if len(cfg.TunUDPAddrs) == 0 {
			return nil, errors.New("socks5: actual tunnel UDP bind addresses are required")
		}
		for _, a := range cfg.TunUDPAddrs {
			if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() {
				return nil, errors.New("socks5: invalid tunnel UDP bind address")
			}
		}
	}
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}

	srv, err := socks5.NewClassicServer(
		cfg.Addr,
		"",
		cfg.Username,
		cfg.Password,
		int(cfg.TCPTimeout/time.Second),
		int(cfg.UDPTimeout/time.Second),
	)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &SOCKS5Server{cfg: cfg, server: srv, ctx: ctx, cancel: cancel,
		ready: make(chan struct{}), clients: make(map[*net.TCPConn]struct{})}
	if cfg.TCPOnly {
		srv.SupportedCommands = []byte{socks5.CmdConnect}
	}
	return s, nil
}

var tcpRelayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// Close closes the listeners so Start returns. RunnerGroup.Done is avoided: it sleeps 3s first.
func (s *SOCKS5Server) Close() error {
	s.lnMu.Lock()
	defer s.lnMu.Unlock()
	s.closed = true
	s.cancel()
	for c := range s.clients {
		_ = c.Close()
	}
	if s.tcp != nil {
		_ = s.tcp.Close()
	}
	if s.udpConn != nil {
		_ = s.udpConn.Close()
	}
	return nil
}

// Ready closes only when all configured listeners have bound.
func (s *SOCKS5Server) Ready() <-chan struct{} { return s.ready }

func (s *SOCKS5Server) Start() error {
	defer func() { _ = s.Close(); s.clientWG.Wait() }()
	err := s.listenAndServe()
	if s.ctx.Err() != nil && errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// Bind every listener before readiness, then retire both as a unit on any error.
// Avoid runnergroup's unconditional three-second shutdown delay.
func (s *SOCKS5Server) listenAndServe() error {
	srv := s.server
	addr, err := net.ResolveTCPAddr("tcp", srv.Addr)
	if err != nil {
		return err
	}
	l, err := net.ListenTCP("tcp", addr)
	if err != nil {
		return err
	}
	s.lnMu.Lock()
	if s.closed {
		s.lnMu.Unlock()
		_ = l.Close()
		return nil
	}
	s.tcp = l
	s.lnMu.Unlock()
	if s.cfg.TCPOnly {
		close(s.ready)
		return s.acceptTCP(l)
	}
	udpAddr, err := net.ResolveUDPAddr("udp", l.Addr().String())
	if err != nil {
		return err
	}
	uc, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return err
	}
	s.lnMu.Lock()
	if s.closed {
		s.lnMu.Unlock()
		_ = uc.Close()
		return nil
	}
	s.udpConn = uc
	srv.UDPConn = uc
	s.lnMu.Unlock()
	close(s.ready)
	errs := make(chan error, 2)
	go func() { errs <- s.acceptTCP(l) }()
	go func() { errs <- s.serveUDP(uc) }()
	err = <-errs
	intentional := s.ctx.Err() != nil
	_ = s.Close()
	other := <-errs
	if intentional {
		return nil
	}
	if err != nil {
		return err
	}
	return other
}

func (s *SOCKS5Server) acceptTCP(l *net.TCPListener) error {
	srv := s.server
	for {
		c, err := l.AcceptTCP()
		if err != nil {
			return err
		}
		s.lnMu.Lock()
		if s.closed {
			s.lnMu.Unlock()
			_ = c.Close()
			return net.ErrClosed
		}
		s.clients[c] = struct{}{}
		s.clientWG.Add(1)
		s.lnMu.Unlock()
		go func(c *net.TCPConn) {
			defer func() {
				_ = c.Close()
				s.lnMu.Lock()
				delete(s.clients, c)
				s.lnMu.Unlock()
				s.clientWG.Done()
			}()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			if err := srv.Negotiate(c); err != nil {
				logSOCKSError("negotiation", c.RemoteAddr(), err)
				return
			}
			r, err := srv.GetRequest(c)
			if err != nil {
				logSOCKSError("request parsing", c.RemoteAddr(), err)
				return
			}
			_ = c.SetDeadline(time.Time{})
			if err := s.TCPHandle(srv, c, r); err != nil && s.ctx.Err() == nil {
				log.Printf("SOCKS TCP handle failed: %v", err)
			}
		}(c)
	}
}

func logSOCKSError(stage string, addr net.Addr, err error) {
	if errors.Is(err, io.EOF) {
		log.Printf("SOCKS client %s closed during %s", addr, stage)
		return
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		log.Printf("SOCKS client %s disconnected during %s: unexpected EOF", addr, stage)
		return
	}
	log.Printf("SOCKS client %s failed during %s: %v", addr, stage, err)
}

func (s *SOCKS5Server) dialTCP(network, _, raddr string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(s.ctx, 15*time.Second)
	defer cancel()
	if s.cfg.DialTCP != nil {
		return s.cfg.DialTCP(ctx, network, raddr)
	}
	// Default (tunnel DNS): one netstack lookup + dial, same as the old things-go WithDial path.
	if s.cfg.Resolver.TunNet != nil {
		return s.cfg.TunNet.DialContext(ctx, network, raddr)
	}
	host, port, err := net.SplitHostPort(raddr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		addr, err := net.ResolveTCPAddr(network, raddr)
		if err != nil {
			return nil, err
		}
		return s.cfg.TunNet.DialContextTCP(ctx, addr)
	}
	resIP, err := s.cfg.Resolver.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	addr, err := net.ResolveTCPAddr(network, net.JoinHostPort(resIP.String(), port))
	if err != nil {
		return nil, err
	}
	return s.cfg.TunNet.DialContextTCP(ctx, addr)
}

func (s *SOCKS5Server) TCPHandle(srv *socks5.Server, c *net.TCPConn, r *socks5.Request) error {
	switch r.Cmd {
	case socks5.CmdConnect:
		rc, err := s.connect(c, r)
		if err != nil {
			return err
		}
		defer func() { _ = rc.Close() }()
		stop := context.AfterFunc(s.ctx, func() { _ = rc.Close() })
		defer stop()
		s.relayTCP(c, rc, time.Duration(srv.TCPTimeout)*time.Second)
		return nil

	case socks5.CmdUDP:
		return s.handleUDPAssociate(c, r)
	}

	return socks5.ErrUnsupportCmd
}

func (s *SOCKS5Server) connect(c net.Conn, r *socks5.Request) (net.Conn, error) {
	rc, err := s.dialTCP("tcp", "", r.Address())
	fail := func() {
		_, _ = socks5.NewReply(socks5.RepHostUnreachable, socks5.ATYPIPv4, []byte{0, 0, 0, 0}, []byte{0, 0}).WriteTo(c)
	}
	if err != nil {
		fail()
		return nil, err
	}
	a, addr, port, err := socks5.ParseAddress(rc.LocalAddr().String())
	if err != nil {
		_ = rc.Close()
		fail()
		return nil, err
	}
	if a == socks5.ATYPDomain {
		addr = addr[1:]
	}
	if _, err = socks5.NewReply(socks5.RepSuccess, a, addr, port).WriteTo(c); err != nil {
		_ = rc.Close()
		return nil, err
	}
	return rc, nil
}

type closeWriter interface {
	CloseWrite() error
}

func (s *SOCKS5Server) relayTCP(a, b net.Conn, timeout time.Duration) {
	var wg sync.WaitGroup
	wg.Add(2)
	relay := func(dst, src net.Conn) {
		defer wg.Done()
		bp := tcpRelayBufPool.Get().(*[]byte)
		buf := *bp
		defer tcpRelayBufPool.Put(bp)
		for {
			if timeout > 0 {
				if err := src.SetReadDeadline(time.Now().Add(timeout)); err != nil {
					return
				}
			}
			n, err := src.Read(buf)
			if n > 0 {
				if _, writeErr := dst.Write(buf[:n]); writeErr != nil {
					return
				}
			}
			if err != nil {
				if cw, ok := dst.(closeWriter); ok {
					_ = cw.CloseWrite()
				}
				return
			}
		}
	}
	go relay(a, b)
	go relay(b, a)
	wg.Wait()
}
