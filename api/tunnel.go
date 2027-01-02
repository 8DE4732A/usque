package api

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/Diniboy1123/usque/internal"
	"github.com/songgao/water"
	"golang.zx2c4.com/wireguard/tun"
)

// NetBuffer is a pool of byte slices with a fixed capacity.
// Helps to reduce memory allocations and improve performance.
// It uses a sync.Pool to manage the byte slices.
// The capacity of the byte slices is set when the pool is created.
type NetBuffer struct {
	capacity int
	buf      sync.Pool
}

// Get returns a byte slice from the pool.
func (n *NetBuffer) Get() []byte {
	return *(n.buf.Get().(*[]byte))
}

// Put places a byte slice back into the pool.
// It checks if the capacity of the byte slice matches the pool's capacity.
// If it doesn't match, the byte slice is not returned to the pool.
func (n *NetBuffer) Put(buf []byte) {
	if cap(buf) != n.capacity {
		return
	}
	n.buf.Put(&buf)
}

// NewNetBuffer creates a new NetBuffer with the specified capacity.
// The capacity must be greater than 0.
func NewNetBuffer(capacity int) *NetBuffer {
	if capacity <= 0 {
		panic("capacity must be greater than 0")
	}
	return &NetBuffer{
		capacity: capacity,
		buf: sync.Pool{
			New: func() interface{} {
				b := make([]byte, capacity)
				return &b
			},
		},
	}
}

// TunnelDevice abstracts a TUN device so that we can use the same tunnel-maintenance code
// regardless of the underlying implementation.
type TunnelDevice interface {
	// ReadPacket reads a packet from the device (using the given mtu) and returns its contents.
	ReadPacket(buf []byte) (int, error)
	// WritePacket writes a packet to the device.
	WritePacket(pkt []byte) error
}

// NetstackAdapter wraps a tun.Device (e.g. from netstack) to satisfy TunnelDevice.
type NetstackAdapter struct {
	dev             tun.Device
	tunnelBufPool   sync.Pool
	tunnelSizesPool sync.Pool
}

func (n *NetstackAdapter) ReadPacket(buf []byte) (int, error) {
	packetBufsPtr := n.tunnelBufPool.Get().(*[][]byte)
	sizesPtr := n.tunnelSizesPool.Get().(*[]int)

	defer func() {
		(*packetBufsPtr)[0] = nil
		n.tunnelBufPool.Put(packetBufsPtr)
		n.tunnelSizesPool.Put(sizesPtr)
	}()

	(*packetBufsPtr)[0] = buf
	(*sizesPtr)[0] = 0

	_, err := n.dev.Read(*packetBufsPtr, *sizesPtr, 0)
	if err != nil {
		return 0, err
	}

	return (*sizesPtr)[0], nil
}

func (n *NetstackAdapter) WritePacket(pkt []byte) error {
	packetBufsPtr := n.tunnelBufPool.Get().(*[][]byte)
	defer func() {
		(*packetBufsPtr)[0] = nil
		n.tunnelBufPool.Put(packetBufsPtr)
	}()

	(*packetBufsPtr)[0] = pkt
	_, err := n.dev.Write(*packetBufsPtr, 0)
	return err
}

// NewNetstackAdapter creates a new NetstackAdapter.
func NewNetstackAdapter(dev tun.Device) TunnelDevice {
	return &NetstackAdapter{
		dev: dev,
		tunnelBufPool: sync.Pool{
			New: func() interface{} {
				buf := make([][]byte, 1)
				return &buf
			},
		},
		tunnelSizesPool: sync.Pool{
			New: func() interface{} {
				sizes := make([]int, 1)
				return &sizes
			},
		},
	}
}

// WaterAdapter wraps a *water.Interface so it satisfies TunnelDevice.
type WaterAdapter struct {
	iface *water.Interface
}

func (w *WaterAdapter) ReadPacket(buf []byte) (int, error) {
	n, err := w.iface.Read(buf)
	if err != nil {
		return 0, err
	}

	return n, nil
}

func (w *WaterAdapter) WritePacket(pkt []byte) error {
	_, err := w.iface.Write(pkt)
	return err
}

// NewWaterAdapter creates a new WaterAdapter.
func NewWaterAdapter(iface *water.Interface) TunnelDevice {
	return &WaterAdapter{iface: iface}
}

// CONNECT-IP context ID 0 is encoded as a one-byte QUIC varint. Reserving this
// byte before packets lets connect-ip-go send outbound datagrams in place.
const datagramContextIDHeadroom = 1

// MaintainTunnelConfig contains runtime settings for tunnel maintenance.
type MaintainTunnelConfig struct {
	TLSConfig         *tls.Config
	KeepalivePeriod   time.Duration
	InitialPacketSize uint16
	Endpoint          net.Addr
	Device            TunnelDevice
	MTU               int
	ReconnectDelay    time.Duration
	AlwaysReconnect   bool
	UseHTTP2          bool
	// OnConnect is a path to an executable run after every successful tunnel
	// connect. It is exec'd directly (no shell, no args) and runs fire-and-forget.
	OnConnect string
	// OnDisconnect is a path to an executable run after every tunnel loss.
	// It is exec'd directly (no shell, no args) and runs fire-and-forget.
	OnDisconnect string
	// HookEnv is a set of USQUE_* environment variables layered on top of the
	// parent process env for OnConnect / OnDisconnect invocations. USQUE_EVENT
	// and USQUE_ENDPOINT are set by MaintainTunnel itself.
	HookEnv map[string]string
	// SocketProtect, if non-nil, is called with each outbound socket fd just
	// after it is created. On Android this should call VpnService.protect() so
	// the socket bypasses the TUN device and avoids a routing loop.
	SocketProtect func(fd int) bool
	// Optional mobile hooks. Reconnect interrupts the active transport without
	// cancelling the lifetime of the TUN. State/Traffic callbacks must be fast.
	Reconnect        <-chan struct{}
	OnState          func(string)
	OnTraffic        func(tx, rx int)
	NetworkAvailable func() bool
}

// cloneHookEnv returns a shallow copy of src so concurrent hook invocations
// do not share a map.
func cloneHookEnv(src map[string]string) map[string]string {
	out := make(map[string]string, len(src)+2)
	for k, v := range src {
		out[k] = v
	}
	return out
}

// MaintainTunnel continuously connects to the MASQUE server, then starts two
// forwarding goroutines: one forwarding from the device to the IP connection (and handling
// any ICMP reply), and the other forwarding from the IP connection to the device.
// If an error occurs in either loop, the connection is closed and a reconnect is attempted.
//
// Parameters:
//   - ctx: context.Context - The context for the connection.
//   - cfg: MaintainTunnelConfig - Tunnel maintenance runtime configuration.
//
// readDevice owns the only device reader for the entire supervisor lifetime.
// A transport reconnect must never start another goroutine reading the same TUN.
type devicePacket struct {
	buf []byte
	n   int
	err error
}

func readDevice(ctx context.Context, dev TunnelDevice, pool *NetBuffer) <-chan devicePacket {
	packets := make(chan devicePacket, 1)
	go func() {
		defer close(packets)
		for ctx.Err() == nil {
			buf := pool.Get()
			n, err := dev.ReadPacket(buf[datagramContextIDHeadroom:])
			p := devicePacket{buf: buf, n: n, err: err}
			select {
			case packets <- p:
			case <-ctx.Done():
				pool.Put(buf)
				return
			}
			if err != nil {
				return
			}
		}
	}()
	return packets
}

func reconnectWait(ctx context.Context, signal <-chan struct{}, d time.Duration) bool {
	// Small jitter avoids synchronized reconnect storms across clients.
	jitter := time.Duration(rand.Int64N(max(int64(d/4), 1)))
	timer := time.NewTimer(d + jitter)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-signal:
		return true
	case <-timer.C:
		return true
	}
}

func nextReconnectDelay(d time.Duration) time.Duration {
	if d >= 30*time.Second {
		return 30 * time.Second
	}
	return min(2*d, 30*time.Second)
}

func MaintainTunnel(ctx context.Context, cfg MaintainTunnelConfig) {
	state := func(s string) {
		if cfg.OnState != nil {
			cfg.OnState(s)
		}
	}
	traffic := func(tx, rx int) {
		if cfg.OnTraffic != nil {
			cfg.OnTraffic(tx, rx)
		}
	}
	if cfg.UseHTTP2 {
		if _, ok := cfg.Endpoint.(*net.TCPAddr); !ok {
			state("error:invalid HTTP/2 endpoint")
			return
		}
	} else {
		if _, ok := cfg.Endpoint.(*net.UDPAddr); !ok {
			state("error:invalid HTTP/3 endpoint")
			return
		}
	}
	if cfg.MTU <= 0 {
		state("error:invalid MTU")
		return
	}
	pool := NewNetBuffer(cfg.MTU + datagramContextIDHeadroom)
	readerCtx, cancelReader := context.WithCancel(ctx)
	defer cancelReader()
	packets := readDevice(readerCtx, cfg.Device, pool)
	base := cfg.ReconnectDelay
	if base <= 0 {
		base = time.Second
	}
	backoff := base
	hadConnection := false
	for ctx.Err() == nil {
		if cfg.NetworkAvailable != nil && !cfg.NetworkAvailable() {
			state("reconnecting")
			select {
			case <-ctx.Done():
				return
			case <-cfg.Reconnect:
				continue
			}
		}
		if !cfg.AlwaysReconnect {
			select {
			case <-ctx.Done():
				return
			case p, ok := <-packets:
				if !ok {
					return
				}
				pool.Put(p.buf)
				if p.err != nil {
					state("error:TUN read failed")
					return
				}
			}
		}
		if hadConnection {
			state("reconnecting")
		} else {
			state("connecting")
		}
		log.Printf("Establishing MASQUE connection to %s", cfg.Endpoint)
		attemptCtx, cancelAttempt := context.WithCancel(ctx)
		changed := make(chan struct{})
		watcherDone := make(chan struct{})
		go func() {
			defer close(watcherDone)
			select {
			case <-attemptCtx.Done():
			case <-cfg.Reconnect:
				close(changed)
				cancelAttempt()
			}
		}()
		closeConn, ipConn, rsp, err := ConnectTunnel(attemptCtx, cfg.TLSConfig,
			internal.DefaultQuicConfig(cfg.KeepalivePeriod, cfg.InitialPacketSize),
			internal.ConnectURI, cfg.Endpoint, cfg.UseHTTP2, cfg.SocketProtect)
		if err != nil || rsp == nil || rsp.StatusCode != 200 {
			if err != nil {
				log.Printf("Failed to connect tunnel: %v", err)
			} else if rsp != nil {
				log.Printf("Tunnel connection failed: %s", rsp.Status)
			}
			if ipConn != nil {
				_ = ipConn.Close()
			}
			if closeConn != nil {
				closeConn()
			}
			// Bound retries and wake early when Android reports a new network.
			cancelAttempt()
			<-watcherDone
			state("reconnecting")
			select {
			case <-changed:
				continue
			default:
			}
			if !reconnectWait(ctx, cfg.Reconnect, backoff) {
				return
			}
			backoff = nextReconnectDelay(backoff)
			continue
		}
		backoff = base
		hadConnection = true
		state("connected")
		log.Println("Connected to MASQUE server")
		if cfg.OnConnect != "" {
			env := cloneHookEnv(cfg.HookEnv)
			env["USQUE_EVENT"] = "connect"
			env["USQUE_ENDPOINT"] = cfg.Endpoint.String()
			RunHook(cfg.OnConnect, env)
		}
		errChan := make(chan error, 2)
		terminalDevice := make(chan struct{}, 1)
		pumpCtx, cancelPumps := context.WithCancel(ctx)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-pumpCtx.Done():
					return
				case p, ok := <-packets:
					if !ok {
						select {
						case terminalDevice <- struct{}{}:
						default:
						}
						errChan <- errors.New("TUN reader stopped")
						return
					}
					if p.err != nil {
						pool.Put(p.buf)
						select {
						case terminalDevice <- struct{}{}:
						default:
						}
						errChan <- fmt.Errorf("TUN read: %w", p.err)
						return
					}
					if pumpCtx.Err() != nil {
						pool.Put(p.buf)
						return
					}
					icmp, err := ipConn.WritePacketBuffer(p.buf, datagramContextIDHeadroom, p.n)
					pool.Put(p.buf)
					if err != nil {
						if errors.As(err, new(*connectip.CloseError)) || cfg.UseHTTP2 {
							errChan <- err
							return
						}
						continue
					}
					traffic(p.n, 0)
					if len(icmp) > 0 {
						if err := cfg.Device.WritePacket(icmp); err != nil {
							select {
							case terminalDevice <- struct{}{}:
							default:
							}
							errChan <- err
							return
						}
					}
				}
			}
		}()
		go func() {
			defer wg.Done()
			for pumpCtx.Err() == nil {
				packet, err := ipConn.ReadPacketZeroCopy()
				if err != nil {
					if pumpCtx.Err() != nil {
						return
					}
					if cfg.UseHTTP2 || errors.As(err, new(*connectip.CloseError)) {
						errChan <- err
						return
					}
					// Do not spin forever on a transport error.
					errChan <- err
					return
				}
				if err := cfg.Device.WritePacket(packet); err != nil {
					select {
					case terminalDevice <- struct{}{}:
					default:
					}
					errChan <- err
					return
				}
				traffic(0, len(packet))
			}
		}()
		networkChanged := false
		select {
		case <-ctx.Done():
		case <-changed:
			networkChanged = true
		case err := <-errChan:
			log.Printf("Tunnel connection lost: %v", err)
		}
		cancelPumps()
		cancelAttempt()
		<-watcherDone
		_ = ipConn.Close()
		if closeConn != nil {
			closeConn()
		}
		// The forwarding pumps no longer read the physical TUN, so joining them
		// cannot leave another device reader behind on each reconnect.
		wg.Wait()
		if cfg.OnDisconnect != "" {
			env := cloneHookEnv(cfg.HookEnv)
			env["USQUE_EVENT"] = "disconnect"
			env["USQUE_ENDPOINT"] = cfg.Endpoint.String()
			RunHook(cfg.OnDisconnect, env)
		}
		if ctx.Err() != nil {
			return
		}
		select {
		case <-terminalDevice:
			state("error:TUN device stopped")
			return
		default:
		}
		state("reconnecting")
		if !networkChanged && !reconnectWait(ctx, cfg.Reconnect, backoff) {
			return
		}
	}
}
