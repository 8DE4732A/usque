package api

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestConnTrackerProtectBeforeConnect(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	called := false
	tracker := &connTracker{socketProtect: func(fd int) bool { called = true; return false }}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err = tracker.dial(ctx, "tcp4", listener.Addr().String())
	if !called || err == nil || !strings.Contains(err.Error(), "VPN socket protection failed") {
		t.Fatalf("called=%v err=%v", called, err)
	}
	tracker = &connTracker{socketProtect: func(fd int) bool { return true }}
	c, err := tracker.dial(ctx, "tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	tracker.closeAll()
	if _, err := c.Write([]byte("test")); err == nil {
		t.Fatal("tracked connection remained open")
	}
	if _, err := tracker.dial(ctx, "tcp4", listener.Addr().String()); err == nil {
		t.Fatal("dial after cleanup succeeded")
	}
}
