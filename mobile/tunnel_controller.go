package mobile

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Diniboy1123/usque/api"
	"github.com/Diniboy1123/usque/config"
	"github.com/Diniboy1123/usque/internal"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	statusIdle         = "idle"
	statusConnecting   = "connecting"
	statusConnected    = "connected"
	statusReconnecting = "reconnecting"
)

// SocketProtector is implemented by Android VpnService. A false result fails closed.
type SocketProtector interface{ Protect(fd int) bool }

// A controller belongs to exactly one VPN session. Stop before Start is terminal.
type TunnelController struct {
	mu                              sync.Mutex
	ctx                             context.Context
	cancel                          context.CancelFunc
	done                            chan struct{}
	started, stopped                bool
	status                          string
	closeDevice                     func()
	socksServer                     *internal.SOCKS5Server
	reconnect                       chan struct{}
	reconnects, tx, rx, handshakeMS atomic.Int64
	networkUnavailable              atomic.Bool
	startTime                       time.Time
	rules                           *ruleRouter
}

func NewTunnelController() *TunnelController {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	close(done)
	return &TunnelController{ctx: ctx, cancel: cancel, done: done, status: statusIdle, reconnect: make(chan struct{}, 1)}
}

func (c *TunnelController) GetStatus() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status
}

func (c *TunnelController) GetSocksReady() bool {
	c.mu.Lock()
	s := c.socksServer
	c.mu.Unlock()
	if s == nil {
		return false
	}
	select {
	case <-s.Ready():
		return true
	default:
		return false
	}
}

func (c *TunnelController) GetStatsJson() string {
	stats := map[string]int64{"txBytes": c.tx.Load(), "rxBytes": c.rx.Load(), "reconnects": c.reconnects.Load(), "handshakeMs": c.handshakeMS.Load()}
	c.mu.Lock()
	r := c.rules
	c.mu.Unlock()
	if r != nil {
		stats["directFlows"] = r.direct.Load()
		stats["warpFlows"] = r.warp.Load()
		dnsFailed, connectFailed, udpUnsupported := r.failedDNS.Load(), r.failedConnect.Load(), r.unsupportedUDP.Load()
		stats["failedFlows"] = dnsFailed + connectFailed + udpUnsupported
		stats["failedDNS"] = dnsFailed
		stats["failedConnect"] = connectFailed
		stats["unsupportedUDP"] = udpUnsupported
		stats["fakePoolExhausted"] = r.poolExhausted.Load()
		stats["dnsQueries"] = r.dnsCount.Load()
	}
	b, _ := json.Marshal(stats)
	return string(b)
}

func (c *TunnelController) setStatus(s string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return
	}
	if s == statusConnected && c.status != statusConnected {
		c.handshakeMS.Store(time.Since(c.startTime).Milliseconds())
	}
	if s == statusReconnecting && c.status != statusReconnecting {
		c.reconnects.Add(1)
		c.startTime = time.Now()
	}
	if s == statusConnecting && c.status != statusConnecting {
		c.startTime = time.Now()
	}
	c.status = s
}

func (c *TunnelController) begin() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.started || c.stopped {
		return errors.New("USQUE_ERR_NETWORK: controller already started or stopped")
	}
	c.started = true
	c.done = make(chan struct{})
	c.status = statusConnecting
	c.startTime = time.Now()
	return nil
}

func (c *TunnelController) finish(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		c.status = statusIdle
	} else if err != nil {
		c.status = "error:" + err.Error()
	} else if len(c.status) < 6 || c.status[:6] != "error:" {
		c.status = statusIdle
	}
	close(c.done)
}

func (c *TunnelController) installResources(closeDev func(), server *internal.SOCKS5Server) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return false
	}
	c.closeDevice = closeDev
	c.socksServer = server
	return true
}

func (c *TunnelController) Stop() {
	c.mu.Lock()
	c.stopped = true
	c.cancel()
	server, closeDev, done := c.socksServer, c.closeDevice, c.done
	c.mu.Unlock()
	if server != nil {
		_ = server.Close()
	}
	if closeDev != nil {
		closeDev()
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		logf("TunnelController.Stop: native shutdown timed out")
	}
	c.mu.Lock()
	c.status = statusIdle
	c.mu.Unlock()
}

func (c *TunnelController) GetRunning() bool {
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

func (c *TunnelController) WaitUntilStopped() {
	c.mu.Lock()
	done := c.done
	c.mu.Unlock()
	<-done
}

func (c *TunnelController) NotifyNetworkChanged() {
	if c.ctx.Err() != nil {
		return
	}
	c.mu.Lock()
	router := c.rules
	c.mu.Unlock()
	if router != nil {
		router.cacheMu.Lock()
		clear(router.cache)
		router.cacheMu.Unlock()
	}
	select {
	case c.reconnect <- struct{}{}:
	default:
	}
}

// Network availability is supplied by the Android underlying-network monitor.
func (c *TunnelController) SetNetworkAvailable(available bool) {
	previous := c.networkUnavailable.Swap(!available)
	if previous != !available {
		c.NotifyNetworkChanged()
	}
}

func (c *TunnelController) maintainConfig(tlsCfg *tls.Config, endpoint net.Addr, dev api.TunnelDevice, mtu int, useHTTP2 bool, protector SocketProtector) api.MaintainTunnelConfig {
	var protect func(int) bool
	if protector != nil {
		protect = protector.Protect
	}
	return api.MaintainTunnelConfig{
		TLSConfig: tlsCfg, KeepalivePeriod: 30 * time.Second, Endpoint: endpoint, Device: dev,
		MTU: mtu, ReconnectDelay: time.Second, AlwaysReconnect: true, UseHTTP2: useHTTP2,
		SocketProtect: protect, Reconnect: c.reconnect, OnState: c.setStatus, NetworkAvailable: func() bool { return !c.networkUnavailable.Load() },
		OnTraffic: func(tx, rx int) { c.tx.Add(int64(tx)); c.rx.Add(int64(rx)) },
	}
}

func prepareConnection(configJson, sni string, useHTTP2, useIPv6 bool) (config.Config, *tls.Config, net.Addr, error) {
	cfg, err := parseConfig(configJson)
	if err != nil {
		return cfg, nil, nil, err
	}
	tlsCfg, err := buildTLSConfig(cfg, sni)
	if err != nil {
		return cfg, nil, nil, err
	}
	endpoint, err := selectEndpoint(cfg, useHTTP2, useIPv6, 443)
	return cfg, tlsCfg, endpoint, err
}

// StartSocksAsync returns after resources are allocated, not after MASQUE connects.
// GetSocksReady reports the actual listener; GetStatus reports transport state.
func (c *TunnelController) StartSocksAsync(configJson, listenAddr, dnsAddrs, sni string, mtu int, useIPv6, useHTTP2 bool, protector SocketProtector) error {
	return c.startSocksAsync(configJson, listenAddr, dnsAddrs, sni, mtu, useIPv6, useHTTP2, protector, nil, "", "")
}

// StartSocksRules enables the optional rule-aware local proxy. The same
// controller must be supplied to Tun2SocksController.StartFullRules for DNS.
func (c *TunnelController) StartSocksRules(configJson, listenAddr, dnsAddrs, sni string, mtu int, useIPv6, useHTTP2 bool, protector SocketProtector, ruleText, upstream, directDNSAddrs string) error {
	return c.StartSocksGeoRules(configJson, listenAddr, dnsAddrs, sni, mtu, useIPv6, useHTTP2, protector, ruleText, upstream, directDNSAddrs, "", "")
}

// StartSocksGeoRules loads only selected database groups before allocating a tunnel.
func (c *TunnelController) StartSocksGeoRules(configJson, listenAddr, dnsAddrs, sni string, mtu int, useIPv6, useHTTP2 bool, protector SocketProtector, ruleText, upstream, directDNSAddrs, sitePath, ipPath string) error {
	rules, err := compileRoutingRules(ruleText, sitePath, ipPath)
	if err != nil {
		return err
	}
	return c.startSocksAsync(configJson, listenAddr, dnsAddrs, sni, mtu, useIPv6, useHTTP2, protector, &rules, upstream, directDNSAddrs)
}

func (c *TunnelController) startSocksAsync(configJson, listenAddr, dnsAddrs, sni string, mtu int, useIPv6, useHTTP2 bool, protector SocketProtector, rules *[]routingRule, upstream, directDNSAddrs string) (err error) {
	if err = c.begin(); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			c.finish(err)
		}
	}()
	cfg, tlsCfg, endpoint, err := prepareConnection(configJson, sni, useHTTP2, useIPv6)
	if err != nil {
		return err
	}
	dnsList, err := parseDNSAddrs(dnsAddrs)
	if err != nil {
		return err
	}
	var addresses []netip.Addr
	for _, v := range []string{cfg.IPv4, cfg.IPv6} {
		if v == "" {
			continue
		}
		a, e := netip.ParseAddr(v)
		if e != nil {
			return fmt.Errorf("invalid local address: %w", e)
		}
		addresses = append(addresses, a)
	}
	if mtu < 1280 || len(addresses) == 0 {
		return errors.New("invalid MTU or local addresses")
	}
	tunDev, tunNet, err := netstack.CreateNetTUN(addresses, dnsList, mtu)
	if err != nil {
		return err
	}
	var closeOnce sync.Once
	closeDev := func() { closeOnce.Do(func() { _ = tunDev.Close() }) }
	resolver := &internal.TunnelDNSResolver{DNSAddrs: dnsList, Timeout: 2 * time.Second, TunNet: tunNet}
	if listenAddr == "" {
		listenAddr = "127.0.0.1:1080"
	}
	socksCfg := internal.SOCKS5Config{Addr: listenAddr, Resolver: resolver, TunNet: tunNet, TunUDPAddrs: addresses, UDPTimeout: 60 * time.Second}
	if rules != nil {
		directDNS := dnsList
		if directDNSAddrs != "" {
			directDNS, err = parseDNSAddrs(directDNSAddrs)
			if err != nil || len(directDNS) == 0 {
				closeDev()
				return errors.New("invalid direct DNS addresses")
			}
		}
		router, e := newRuleRouterFromRules(*rules, protector, dnsList, directDNS, addresses, tunNet, upstream)
		if e != nil {
			closeDev()
			return e
		}
		socksCfg.DialTCP = router.DialTCP
		socksCfg.DialRoutedUDP = router.DialUDP
		c.mu.Lock()
		c.rules = router
		c.mu.Unlock()
	}
	server, err := internal.NewSOCKS5Server(socksCfg)
	if err != nil {
		closeDev()
		return err
	}
	if !c.installResources(closeDev, server) {
		_ = server.Close()
		closeDev()
		return context.Canceled
	}

	go func() {
		var result error
		tunnelDone := make(chan struct{})
		serverDone := make(chan error, 1)
		go func() {
			defer close(tunnelDone)
			api.MaintainTunnel(c.ctx, c.maintainConfig(tlsCfg, endpoint, api.NewNetstackAdapter(tunDev), mtu, useHTTP2, protector))
		}()
		go func() { serverDone <- server.Start() }()
		serverFinished, tunnelFinished := false, false
		select {
		case <-c.ctx.Done():
		case result = <-serverDone:
			serverFinished = true
		case <-tunnelDone:
			tunnelFinished = true
			if c.ctx.Err() == nil {
				result = errors.New("MASQUE supervisor ended")
			}
		}
		intentional := c.ctx.Err() != nil
		c.cancel()
		_ = server.Close()
		closeDev()
		if !serverFinished {
			if stopErr := <-serverDone; result == nil && !intentional {
				result = stopErr
			}
		}
		if !tunnelFinished {
			<-tunnelDone
		}
		if intentional {
			result = nil
		} else if result == nil {
			result = errors.New("SOCKS listener ended")
		}
		c.finish(result)
	}()
	return nil
}

// StartSocks retains the blocking API for existing native clients.
func (c *TunnelController) StartSocks(configJson, listenAddr, dnsAddrs, sni string, mtu int, useIPv6, useHTTP2 bool, protector SocketProtector) error {
	if err := c.StartSocksAsync(configJson, listenAddr, dnsAddrs, sni, mtu, useIPv6, useHTTP2, protector); err != nil {
		return err
	}
	c.WaitUntilStopped()
	s := c.GetStatus()
	if len(s) >= 6 && s[:6] == "error:" {
		return errors.New(s[6:])
	}
	return nil
}

// StartVpnProtected takes ownership of the detached fd even on validation failure.
func (c *TunnelController) StartVpnProtected(configJson string, tunFd int, dnsAddrs, sni string, mtu int, useIPv6, useHTTP2 bool, protector SocketProtector) error {
	dev, err := newFdTunDevice(tunFd, mtu)
	if err != nil {
		return err
	}
	return c.startVPN(configJson, dev, dnsAddrs, sni, mtu, useIPv6, useHTTP2, protector)
}

func (c *TunnelController) StartVpn(configJson string, tunFd int, dnsAddrs, sni string, mtu int, useIPv6, useHTTP2 bool) error {
	return c.StartVpnProtected(configJson, tunFd, dnsAddrs, sni, mtu, useIPv6, useHTTP2, nil)
}

func (c *TunnelController) startVPN(configJson string, dev *fdTunDevice, dnsAddrs, sni string, mtu int, useIPv6, useHTTP2 bool, protector SocketProtector) (err error) {
	var once sync.Once
	closeDev := func() { once.Do(func() { _ = dev.Close() }) }
	if err = c.begin(); err != nil {
		closeDev()
		return err
	}
	defer func() {
		if err != nil {
			closeDev()
			c.finish(err)
		}
	}()
	_, tlsCfg, endpoint, err := prepareConnection(configJson, sni, useHTTP2, useIPv6)
	if err != nil {
		return err
	}
	if mtu < 1280 {
		return errors.New("invalid MTU")
	}
	if !c.installResources(closeDev, nil) {
		return context.Canceled
	}
	go func() {
		api.MaintainTunnel(c.ctx, c.maintainConfig(tlsCfg, endpoint, dev, mtu, useHTTP2, protector))
		closeDev()
		c.finish(nil)
	}()
	return nil
}
