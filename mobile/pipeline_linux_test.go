//go:build linux && !android

package mobile

import (
	"golang.org/x/sys/unix"
	"testing"
	"time"
)

func TestBridgeIdleStopClosesFd(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fds[1]) }()
	bridge := NewTun2SocksController()
	if err := bridge.StartFull(fds[0], "100.96.0.6", "fd00::6", "1.1.1.1", "127.0.0.1:1080", "", 1280); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	done := make(chan struct{})
	go func() { bridge.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("idle TUN pump did not wake on stop")
	}
	if bridge.GetRunning() {
		t.Fatal("bridge still running")
	}
	if _, err = unix.FcntlInt(uintptr(fds[0]), unix.F_GETFD, 0); err != unix.EBADF {
		t.Fatalf("TUN fd not released: %v", err)
	}
}

func TestBridgeValidationOwnsFd(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fds[1]) }()
	bridge := NewTun2SocksController()
	if err := bridge.StartFull(fds[0], "invalid", "", "", "127.0.0.1:1080", "", 1280); err == nil {
		t.Fatal("invalid config accepted")
	}
	if _, err = unix.FcntlInt(uintptr(fds[0]), unix.F_GETFD, 0); err != unix.EBADF {
		t.Fatalf("fd leaked: %v", err)
	}
}
