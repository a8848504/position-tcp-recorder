package recording

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sort"
	"sync/atomic"
	"testing"
	"time"
)

// Use a controlled Conn because a real TCP Write may accept a full payload
// into the kernel before a peer reset becomes observable.
type partialWriteConn struct {
	net.Conn
	output  bytes.Buffer
	fail    bool
	onClose func()
}

func (c *partialWriteConn) Write(p []byte) (int, error) {
	if c.fail {
		n, _ := c.output.Write(p[:2])
		return n, io.ErrUnexpectedEOF
	}
	return c.output.Write(p)
}
func (c *partialWriteConn) SetWriteDeadline(time.Time) error { return nil }
func (c *partialWriteConn) Close() error {
	if c.onClose != nil {
		c.onClose()
	}
	return nil
}

func TestPartialWriteErrorContinuesOnlyUnwrittenSuffix(t *testing.T) {
	control := &ReplayControl{}
	if err := control.start(); err != nil {
		t.Fatal(err)
	}
	defer control.finish()
	second := &partialWriteConn{}
	s := &replaySession{control: control, changed: make(chan struct{})}
	first := &partialWriteConn{fail: true, onClose: func() { s.setLink(&replayLink{conn: second}) }}
	s.setLink(&replayLink{conn: first})
	var sent atomic.Int64
	if err := s.write(context.Background(), 0, []byte{0, 'A', 0xff, 'B', 'C'}, &sent); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.output.Bytes(), []byte{0, 'A'}) || !bytes.Equal(second.output.Bytes(), []byte{0xff, 'B', 'C'}) || sent.Load() != 5 {
		t.Fatalf("prefix=%x suffix=%x sent=%d", first.output.Bytes(), second.output.Bytes(), sent.Load())
	}
}

func TestMultipleConnectionsRecoverTogether(t *testing.T) {
	listener, port := startServer(t)
	address := listener.Addr().String()
	first := make(chan net.Conn, 2)
	go func() {
		for range 2 {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				var b [1]byte
				if _, err := io.ReadFull(c, b[:]); err == nil {
					first <- c
				} else {
					c.Close()
				}
			}(c)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	control := &ReplayControl{}
	statuses := make(chan ReplayConnectionStatus, 128)
	r := writeRecording(t, []Event{{Kind: Open, Session: 0}, {Kind: Open, Session: 1}, {Kind: Data, Session: 0, Payload: []byte{0x10}}, {Kind: Data, Session: 1, Payload: []byte{0x20}}, {Kind: Data, Session: 0, OffsetNS: 400_000_000, Payload: []byte{0x11}}, {Kind: Data, Session: 1, OffsetNS: 400_000_000, Payload: []byte{0x21}}, {Kind: Close, Session: 0, OffsetNS: 500_000_000}, {Kind: Close, Session: 1, OffsetNS: 500_000_000}})
	done := make(chan error, 1)
	go func() {
		done <- Replay(ctx, r, ReplayOptions{Host: "127.0.0.1", Port: port, Speed: 1, Control: control, ConnectionStatus: func(s ReplayConnectionStatus) { statuses <- s }})
	}()
	var clients []net.Conn
	for range 2 {
		select {
		case c := <-first:
			clients = append(clients, c)
		case <-ctx.Done():
			t.Fatal("not all sessions connected")
		}
	}
	control.Pause()
	listener.Close()
	for _, c := range clients {
		c.(*net.TCPConn).SetLinger(0)
		c.Close()
	}
	awaitStatus(t, statuses, "disconnected")
	awaitStatus(t, statuses, "disconnected")
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	received := make(chan []byte, 2)
	go func() {
		for range 2 {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); b, _ := io.ReadAll(c); received <- b }(c)
		}
	}()
	control.Resume()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("multiple reconnect holds deadlocked")
	}
	var got []string
	for range 2 {
		select {
		case b := <-received:
			got = append(got, string(b))
		case <-ctx.Done():
			t.Fatal("missing recovered session")
		}
	}
	sort.Strings(got)
	if got[0] != string([]byte{0x11}) || got[1] != string([]byte{0x21}) {
		t.Fatalf("sessions restarted or mixed: %q", got)
	}
}

func awaitStatus(t *testing.T, ch <-chan ReplayConnectionStatus, phase string) ReplayConnectionStatus {
	t.Helper()
	timer := time.NewTimer(4 * time.Second)
	defer timer.Stop()
	for {
		select {
		case s := <-ch:
			if s.Phase == phase {
				return s
			}
		case <-timer.C:
			t.Fatalf("missing connection state %s", phase)
		}
	}
}

func TestPauseRestartServerAndContinueFromPosition(t *testing.T) {
	for _, beforeResume := range []bool{true, false} {
		t.Run(map[bool]string{true: "server_ready_before_continue", false: "continue_waits_for_server"}[beforeResume], func(t *testing.T) {
			listener, port := startServer(t)
			address := listener.Addr().String()
			first := make(chan net.Conn, 1)
			go func() {
				c, err := listener.Accept()
				if err != nil {
					return
				}
				var b [1]byte
				if _, err := io.ReadFull(c, b[:]); err == nil && b[0] == 0x41 {
					first <- c
				} else {
					c.Close()
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			control := &ReplayControl{}
			statuses := make(chan ReplayConnectionStatus, 64)
			var attempts atomic.Int32
			r := writeRecording(t, []Event{{Kind: Open, Session: 0}, {Kind: Data, Session: 0, Payload: []byte{0x41}}, {Kind: Data, Session: 0, OffsetNS: 400_000_000, Payload: []byte{0xff}}, {Kind: Data, Session: 0, OffsetNS: 800_000_000, Payload: []byte{0}}, {Kind: Close, Session: 0, OffsetNS: 900_000_000}})
			done := make(chan error, 1)
			go func() {
				done <- Replay(ctx, r, ReplayOptions{Host: "127.0.0.1", Port: port, Speed: 1, Control: control, ConnectionStatus: func(s ReplayConnectionStatus) {
					if s.Phase == "connecting" {
						attempts.Add(1)
					}
					statuses <- s
				}})
			}()
			var old net.Conn
			select {
			case old = <-first:
			case <-ctx.Done():
				t.Fatal("initial payload missing")
			}
			defer old.Close()
			control.Pause()
			old.(*net.TCPConn).SetLinger(0)
			old.Close()
			listener.Close()
			awaitStatus(t, statuses, "disconnected")
			initialAttempts := attempts.Load()
			time.Sleep(450 * time.Millisecond)
			if attempts.Load() != initialAttempts {
				t.Fatal("retried while manually paused")
			}
			if !beforeResume {
				control.Resume()
				awaitStatus(t, statuses, "retrying")
			}
			restarted, err := net.Listen("tcp", address)
			if err != nil {
				t.Fatal(err)
			}
			defer restarted.Close()
			type receipt struct {
				value byte
				at    time.Time
				err   error
			}
			accepted := make(chan time.Time, 1)
			received := make(chan receipt, 3)
			go func() {
				c, err := restarted.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				accepted <- time.Now()
				for {
					var b [1]byte
					_, err := io.ReadFull(c, b[:])
					received <- receipt{b[0], time.Now(), err}
					if err != nil {
						return
					}
				}
			}()
			if beforeResume {
				select {
				case <-accepted:
					t.Fatal("reconnected before continue")
				case <-time.After(80 * time.Millisecond):
				}
				control.Resume()
			}
			var connectedAt time.Time
			select {
			case connectedAt = <-accepted:
			case <-ctx.Done():
				t.Fatal("did not reconnect")
			}
			var bytes []byte
			var times []time.Time
			for range 2 {
				select {
				case r := <-received:
					if r.err != nil {
						t.Fatal(r.err)
					}
					bytes = append(bytes, r.value)
					times = append(times, r.at)
				case <-ctx.Done():
					t.Fatal("remaining payload missing")
				}
			}
			if len(bytes) != 2 || bytes[0] != 0xff || bytes[1] != 0 {
				t.Fatalf("repeated prefix or corrupt suffix: %x", bytes)
			}
			if times[0].Sub(connectedAt) < 180*time.Millisecond || times[1].Sub(times[0]) < 200*time.Millisecond {
				t.Fatal("recovery lost the remaining timeline gap", times)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("replay never completed")
			}
		})
	}
}

func TestRecoveryWhilePlayingAndStopDuringRetry(t *testing.T) {
	listener, port := startServer(t)
	first := make(chan net.Conn, 1)
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err == nil {
			first <- c
		} else {
			c.Close()
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	statuses := make(chan ReplayConnectionStatus, 64)
	r := writeRecording(t, []Event{{Kind: Open, Session: 0}, {Kind: Data, Session: 0, Payload: []byte("A")}, {Kind: Data, Session: 0, OffsetNS: 10_000_000_000, Payload: []byte("B")}, {Kind: Close, Session: 0, OffsetNS: 11_000_000_000}})
	control := &ReplayControl{}
	done := make(chan error, 1)
	go func() {
		done <- Replay(ctx, r, ReplayOptions{Host: "127.0.0.1", Port: port, Speed: 1, Control: control, ConnectionStatus: func(s ReplayConnectionStatus) { statuses <- s }})
	}()
	var old net.Conn
	select {
	case old = <-first:
	case <-time.After(3 * time.Second):
		t.Fatal("initial connect failed")
	}
	defer old.Close()
	old.(*net.TCPConn).SetLinger(0)
	old.Close()
	listener.Close()
	awaitStatus(t, statuses, "retrying")
	control.Pause() // Manual pause must still work while automatic recovery holds the clock.
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("stop blocked in reconnect/pause")
	}
}

func TestReplayStartsBeforeServer(t *testing.T) {
	listener, port := startServer(t)
	address := listener.Addr().String()
	listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	statuses := make(chan ReplayConnectionStatus, 64)
	r := writeRecording(t, []Event{{Kind: Open, Session: 0}, {Kind: Data, Session: 0, Payload: []byte{0, 0xff, 'B'}}, {Kind: Close, Session: 0}})
	done := make(chan error, 1)
	go func() {
		done <- Replay(ctx, r, ReplayOptions{Host: "127.0.0.1", Port: port, Speed: 1, ConnectionStatus: func(s ReplayConnectionStatus) { statuses <- s }})
	}()
	awaitStatus(t, statuses, "retrying")
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	got := make(chan []byte, 1)
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b, _ := io.ReadAll(c)
		got <- b
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("server startup not recovered")
	}
	select {
	case b := <-got:
		if string(b) != string([]byte{0, 0xff, 'B'}) {
			t.Fatalf("%x", b)
		}
	case <-ctx.Done():
		t.Fatal("no payload")
	}
}

func TestReconnectHoldsOverlapManualPause(t *testing.T) {
	c := &ReplayControl{}
	if err := c.start(); err != nil {
		t.Fatal(err)
	}
	defer c.finish()
	hold1, hold2 := c.hold(), c.hold()
	c.Pause()
	hold1()
	hold1()
	c.Resume()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.wait(ctx, 80*time.Millisecond) }()
	select {
	case <-done:
		t.Fatal("one hold resumed another")
	case <-time.After(100 * time.Millisecond):
	}
	start := time.Now()
	hold2()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("hold never released")
	}
	if time.Since(start) < 50*time.Millisecond {
		t.Fatal("overlapping pause counted incorrectly")
	}
}

func TestServerClosesAfterFinalPayloadDoesNotRetry(t *testing.T) {
	listener, port := startServer(t)
	got := make(chan struct{})
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err == nil {
			close(got)
		}
		listener.Close()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r := writeRecording(t, []Event{{Kind: Open, Session: 0}, {Kind: Data, Session: 0}, {Kind: Data, Session: 0, Payload: []byte("A")}, {Kind: Close, Session: 0, OffsetNS: 250_000_000}})
	if err := Replay(ctx, r, ReplayOptions{Host: "127.0.0.1", Port: port, Speed: 1}); err != nil {
		t.Fatal("reconnecting after all bytes sent", err)
	}
	select {
	case <-got:
	default:
		t.Fatal("no last payload")
	}
}

func TestImmediatelyClosingServerDoesNotSpinReconnects(t *testing.T) {
	listener, port := startServer(t)
	var accepted atomic.Int32
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			c.(*net.TCPConn).SetLinger(0)
			c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	r := writeRecording(t, []Event{{Kind: Open, Session: 0}, {Kind: Data, Session: 0, OffsetNS: 10_000_000_000, Payload: []byte("A")}, {Kind: Close, Session: 0, OffsetNS: 11_000_000_000}})
	if err := Replay(ctx, r, ReplayOptions{Host: "127.0.0.1", Port: port, Speed: 1}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if accepted.Load() != 1 {
		t.Fatalf("rapid reconnect loop: %d connections in 600ms", accepted.Load())
	}
}
