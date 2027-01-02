package mobile

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func dnsFailure(query []byte, code dnsmessage.RCode) []byte {
	var q dnsmessage.Message
	if q.Unpack(query) != nil {
		return nil
	}
	reply := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, OpCode: q.OpCode, RecursionDesired: q.RecursionDesired, RecursionAvailable: true, RCode: code}, Questions: q.Questions}
	b, _ := reply.Pack()
	return b
}

func (r *ruleRouter) answerDNS(ctx context.Context, query []byte, udp bool) []byte {
	var q dnsmessage.Message
	if q.Unpack(query) != nil || q.Response || q.OpCode != 0 || len(q.Questions) != 1 {
		return dnsFailure(query, dnsmessage.RCodeFormatError)
	}
	r.dnsCount.Add(1)
	question := q.Questions[0]
	host := normalizedDomain(question.Name.String())
	answer := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RecursionDesired: q.RecursionDesired, RecursionAvailable: true}, Questions: q.Questions}
	switch {
	case question.Class == dnsmessage.ClassINET && (question.Type == dnsmessage.TypeA || question.Type == dnsmessage.TypeAAAA):
		if !validRuleDomain(host) {
			return dnsFailure(query, dnsmessage.RCodeNameError)
		}
		ip, err := allocateFake(host, question.Type == dnsmessage.TypeAAAA)
		if err != nil {
			if errors.Is(err, errFakePoolFull) {
				r.poolExhausted.Add(1)
			}
			return dnsFailure(query, dnsmessage.RCodeServerFailure)
		}
		record := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: question.Class, TTL: fakeTTL}}
		if ip.Is4() {
			record.Body = &dnsmessage.AResource{A: ip.As4()}
		} else {
			record.Body = &dnsmessage.AAAAResource{AAAA: ip.As16()}
		}
		answer.Answers = []dnsmessage.Resource{record}
		b, err := answer.Pack()
		if err != nil {
			return dnsFailure(query, dnsmessage.RCodeServerFailure)
		}
		return b
	case question.Type == dnsmessage.Type(64) || question.Type == dnsmessage.Type(65) || question.Type == dnsmessage.Type(255):
		// SVCB/HTTPS hints and ANY replies can expose real addresses and bypass
		// the fake-address mapping; return NODATA
		// and let the client ask for the standard A/AAAA records.
		b, _ := answer.Pack()
		return b
	default:
		ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
		defer cancel()
		b, err := r.exchangeDNS(ctx, r.dnsAction(host), query)
		if err != nil {
			return dnsFailure(query, dnsmessage.RCodeServerFailure)
		}
		b, err = filterDNSAddressRecords(b)
		if err != nil {
			return dnsFailure(query, dnsmessage.RCodeServerFailure)
		}
		if udp {
			limit := 512
			for _, rr := range q.Additionals {
				if rr.Header.Type == dnsmessage.TypeOPT {
					limit = min(1232, max(512, int(rr.Header.Class)))
					break
				}
			}
			if len(b) > limit {
				answer.Truncated = true
				answer.RCode = dnsmessage.RCodeSuccess
				short, _ := answer.Pack()
				return short
			}
		}
		return b
	}
}

// Do not expose real address glue or HTTPS/SVCB hints in non-address
// replies. Leave other records intact and invalidate the AD bit if edited.
func filterDNSAddressRecords(raw []byte) ([]byte, error) {
	var reply dnsmessage.Message
	if err := reply.Unpack(raw); err != nil {
		return nil, err
	}
	changed := false
	filter := func(records []dnsmessage.Resource) []dnsmessage.Resource {
		out := records[:0]
		for _, rr := range records {
			switch rr.Header.Type {
			case dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.Type(64), dnsmessage.Type(65):
				changed = true
			default:
				out = append(out, rr)
			}
		}
		return out
	}
	reply.Answers = filter(reply.Answers)
	reply.Authorities = filter(reply.Authorities)
	reply.Additionals = filter(reply.Additionals)
	if !changed {
		return raw, nil
	}
	reply.AuthenticData = false
	packed, err := reply.Pack()
	if err != nil {
		return nil, err
	}
	if len(packed) > 65535 {
		return nil, errors.New("filtered DNS response too large")
	}
	return packed, nil
}

func (r *ruleRouter) serveDNSStream(ctx context.Context, conn net.Conn) error {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	for ctx.Err() == nil {
		_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return err
		}
		n := int(binary.BigEndian.Uint16(size[:]))
		if n < 12 {
			return errors.New("invalid DNS TCP frame")
		}
		query := make([]byte, n)
		if _, err := io.ReadFull(conn, query); err != nil {
			return err
		}
		answer := r.answerDNS(ctx, query, false)
		if len(answer) == 0 || len(answer) > 65535 {
			return errors.New("invalid DNS answer")
		}
		frame := make([]byte, len(answer)+2)
		binary.BigEndian.PutUint16(frame, uint16(len(answer)))
		copy(frame[2:], answer)
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write(frame); err != nil {
			return err
		}
	}
	return ctx.Err()
}
func (r *ruleRouter) serveDNSDatagrams(ctx context.Context, conn net.Conn) {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	buf := make([]byte, 65535)
	for ctx.Err() == nil {
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		b := r.answerDNS(ctx, buf[:n], true)
		if len(b) > 0 {
			_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
			if _, err = conn.Write(b); err != nil {
				return
			}
		}
	}
}
