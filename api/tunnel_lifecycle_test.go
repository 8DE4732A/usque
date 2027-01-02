package api

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

type controlledDevice struct {
	input       chan []byte
	active, max atomic.Int32
}

func (d *controlledDevice) ReadPacket(b []byte) (int, error) {
	n := d.active.Add(1)
	defer d.active.Add(-1)
	for {
		prev := d.max.Load()
		if n <= prev || d.max.CompareAndSwap(prev, n) {
			break
		}
	}
	p, ok := <-d.input
	if !ok {
		return 0, errors.New("closed")
	}
	return copy(b, p), nil
}
func (*controlledDevice) WritePacket([]byte) error { return nil }
func TestDeviceReaderSurvivesConsumers(t *testing.T) {
	d := &controlledDevice{input: make(chan []byte)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pool := NewNetBuffer(1281)
	packets := readDevice(ctx, d, pool)
	for i := 0; i < 40; i++ {
		d.input <- []byte{byte(i)}
		p := <-packets
		if p.n != 1 || p.buf[1] != byte(i) {
			t.Fatalf("bad packet %d", i)
		}
		pool.Put(p.buf)
	}
	cancel()
	close(d.input)
	select {
	case <-packets:
	case <-time.After(time.Second):
		t.Fatal("reader not retired")
	}
	if d.max.Load() != 1 {
		t.Fatal("overlapping readers")
	}
}
func TestReconnectWakeAndBackoff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	signal := make(chan struct{}, 1)
	signal <- struct{}{}
	if !reconnectWait(ctx, signal, time.Hour) {
		t.Fatal("signal did not wake")
	}
	cancel()
	if reconnectWait(ctx, nil, time.Hour) {
		t.Fatal("cancel did not wake")
	}
	d := time.Second
	for i := 0; i < 20; i++ {
		d = nextReconnectDelay(d)
	}
	if d != 30*time.Second {
		t.Fatalf("unexpected cap %v", d)
	}
}
