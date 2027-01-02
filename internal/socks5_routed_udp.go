package internal

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"
)

const maxRoutedUDPFlows = 128
const routedQueueSize = 64

type routedUDPFlow struct {
	conn  net.Conn
	reply netip.AddrPort
	out   chan []byte
	done  chan struct{}
}

func routedKey(host string, port uint16) string {
	return net.JoinHostPort(host, strconv.Itoa(int(port)))
}

func (f *routedUDPFlow) enqueue(payload []byte) {
	// The read buffer is returned to a pool by the caller. The bounded queue
	// owns a copy; never block the shared local UDP listener on a slow flow.
	select {
	case <-f.done:
		return
	default:
	}
	select {
	case f.out <- append([]byte(nil), payload...):
	case <-f.done:
	default:
	}
}

func (a *udpAssoc) tryRouted(host string, port uint16, payload []byte) bool {
	// A first DNS lookup may hold the association lock; do not block the shared
	// listener waiting for it. The bounded creation workers handle that case.
	if !a.mu.TryLock() {
		return false
	}
	flow := a.routed[routedKey(host, port)]
	closed := a.closed
	a.mu.Unlock()
	if closed {
		return true
	}
	if flow == nil {
		return false
	}
	flow.enqueue(payload)
	return true
}

func (a *udpAssoc) sendRouted(ctx context.Context, host string, port uint16, payload []byte) error {
	key := routedKey(host, port)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return net.ErrClosed
	}
	flow := a.routed[key]
	if flow == nil {
		if len(a.routed) >= maxRoutedUDPFlows {
			return errors.New("UDP route limit")
		}
		// Serialize initial connection per association; bounded worker pool keeps
		// slow DNS from blocking the shared listener.
		conn, reply, err := a.s.cfg.DialRoutedUDP(ctx, host, port)
		if err != nil {
			return err
		}
		if !reply.IsValid() {
			_ = conn.Close()
			return errors.New("invalid UDP reply address")
		}
		flow = &routedUDPFlow{conn: conn, reply: reply, out: make(chan []byte, routedQueueSize), done: make(chan struct{})}
		if a.routed == nil {
			a.routed = make(map[string]*routedUDPFlow)
		}
		a.routed[key] = flow
		go a.readRouted(key, flow)
		go a.writeRouted(flow)
	}
	flow.enqueue(payload)
	return nil
}
func (a *udpAssoc) routedIdle() time.Duration {
	timeout := a.s.cfg.UDPTimeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	return timeout
}
func (a *udpAssoc) writeRouted(f *routedUDPFlow) {
	defer func() { _ = f.conn.Close() }()
	for {
		select {
		case <-f.done:
			return
		case <-a.routeCtx.Done():
			return
		case payload := <-f.out:
			_ = f.conn.SetReadDeadline(time.Now().Add(a.routedIdle()))
			_ = f.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := f.conn.Write(payload); err != nil {
				return
			}
		}
	}
}
func (a *udpAssoc) readRouted(key string, f *routedUDPFlow) {
	defer func() {
		close(f.done)
		a.mu.Lock()
		if a.routed[key] == f {
			delete(a.routed, key)
		}
		a.mu.Unlock()
		_ = f.conn.Close()
	}()
	stop := context.AfterFunc(a.routeCtx, func() { _ = f.conn.Close() })
	defer stop()
	bp := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bp)
	b := *bp
	for {
		_ = f.conn.SetReadDeadline(time.Now().Add(a.routedIdle()))
		n, err := f.conn.Read(b[udpFrameHdrMax:])
		if err != nil {
			return
		}
		a.s.udp.mu.Lock()
		client := a.client
		a.s.udp.mu.Unlock()
		if !client.IsValid() {
			continue
		}
		start := frameHeader(b, f.reply, udpFrameHdrMax)
		if _, err = a.s.udpConn.WriteToUDPAddrPort(b[start:udpFrameHdrMax+n], client); err != nil {
			return
		}
	}
}
