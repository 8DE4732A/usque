// gomobile includes this resolver for Android registration/bootstrap DNS.
// VPN traffic uses the configured in-tunnel DNS; upstream SOCKS names are
// forwarded to the SOCKS server without local lookup.
package mobile

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

var bootstrapDNS = []string{"1.1.1.1:53", "1.0.0.1:53", "[2606:4700:4700::1111]:53", "[2606:4700:4700::1001]:53"}

func init() {
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		// A local stream adapter makes net.Resolver supply the standard TCP length
		// prefix. The actual exchange honors the requested UDP/TCP network.
		client, worker := net.Pipe()
		go func() {
			defer func() { _ = worker.Close() }()
			stop := context.AfterFunc(ctx, func() { _ = worker.Close() })
			defer stop()
			var size [2]byte
			if _, err := io.ReadFull(worker, size[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(size[:]))
			if n < 12 {
				return
			}
			query := make([]byte, n)
			if _, err := io.ReadFull(worker, query); err != nil {
				return
			}
			response, err := raceDNS(ctx, network, bootstrapDNS, query)
			if err != nil {
				return
			}
			binary.BigEndian.PutUint16(size[:], uint16(len(response)))
			if _, err = worker.Write(size[:]); err == nil {
				_, _ = worker.Write(response)
			}
		}()
		return client, nil
	}}
}

func raceDNS(ctx context.Context, network string, servers []string, query []byte) ([]byte, error) {
	if len(query) < 12 || len(servers) == 0 {
		return nil, errors.New("invalid DNS request")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	type result struct {
		data []byte
		err  error
	}
	results := make(chan result, len(servers))
	for i, server := range servers {
		go func() {
			// Avoid creating four sockets for every healthy IPv4 lookup.
			if i > 0 {
				timer := time.NewTimer(time.Duration(i) * 150 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-ctx.Done():
					results <- result{err: ctx.Err()}
					return
				case <-timer.C:
				}
			}
			data, err := exchangeDNS(ctx, network, server, query)
			results <- result{data, err}
		}()
	}
	var fallback []byte
	for range servers {
		select {
		case <-ctx.Done():
			if fallback != nil {
				return fallback, nil
			}
			return nil, ctx.Err()
		case r := <-results:
			if r.err != nil {
				continue
			}
			code := r.data[3] & 0x0f
			if code == 0 || code == 3 {
				return r.data, nil
			}
			fallback = r.data
		}
	}
	if fallback != nil {
		return fallback, nil
	}
	return nil, errors.New("all DNS bootstrap servers failed")
}
func exchangeDNS(ctx context.Context, network, server string, query []byte) ([]byte, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, server)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	var response []byte
	if network == "tcp" || network == "tcp4" || network == "tcp6" {
		frame := make([]byte, 2+len(query))
		binary.BigEndian.PutUint16(frame, uint16(len(query)))
		copy(frame[2:], query)
		if _, err = conn.Write(frame); err != nil {
			return nil, err
		}
		var size [2]byte
		if _, err = io.ReadFull(conn, size[:]); err != nil {
			return nil, err
		}
		response = make([]byte, int(binary.BigEndian.Uint16(size[:])))
		if _, err = io.ReadFull(conn, response); err != nil {
			return nil, err
		}
	} else {
		if _, err = conn.Write(query); err != nil {
			return nil, err
		}
		b := make([]byte, 65535)
		n, e := conn.Read(b)
		if e != nil {
			return nil, e
		}
		response = b[:n]
	}
	if len(response) < 12 || response[0] != query[0] || response[1] != query[1] || response[2]&0x80 == 0 {
		return nil, errors.New("invalid DNS response")
	}
	return response, nil
}
