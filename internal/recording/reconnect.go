package recording

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const reconnectInterval = time.Second

type ReplayConnectionStatus struct {
	Session uint32
	Phase   string // connecting, disconnected, retrying, connected, closed
	Attempt int
	Detail  string
}

type replayLink struct {
	conn net.Conn
	dead atomic.Bool
}

func (l *replayLink) close() {
	if !l.dead.Swap(true) {
		l.conn.Close()
	}
}

// The manager watches EOF even while playback is paused. It never reads ahead
// in the recording and never replays already-written data after reconnecting.
type replaySession struct {
	ctx, retryCtx     context.Context
	cancel, stopRetry context.CancelFunc
	control           *ReplayControl
	address           string
	id                uint32
	notify            func(ReplayConnectionStatus)
	remaining         atomic.Int64
	mu                sync.Mutex
	link              *replayLink
	changed           chan struct{}
	done              chan struct{}
}

func newReplaySession(ctx context.Context, control *ReplayControl, address string, id uint32, count int64, notify func(ReplayConnectionStatus)) *replaySession {
	ctx, cancel := context.WithCancel(ctx)
	retryCtx, stopRetry := context.WithCancel(ctx)
	s := &replaySession{ctx: ctx, retryCtx: retryCtx, cancel: cancel, stopRetry: stopRetry, control: control, address: address, id: id, notify: notify, changed: make(chan struct{}), done: make(chan struct{})}
	s.remaining.Store(count)
	// Acquire before launching the manager, so the feeder cannot advance while
	// the first connection is being established.
	release := control.hold()
	go s.run(release)
	return s
}

func (s *replaySession) state(phase string, attempt int, err error) {
	value := ReplayConnectionStatus{Session: s.id, Phase: phase, Attempt: attempt}
	if err != nil {
		value.Detail = err.Error()
	}
	s.notify(value)
}

func (s *replaySession) setLink(link *replayLink) {
	s.mu.Lock()
	s.link = link
	close(s.changed)
	s.changed = make(chan struct{})
	s.mu.Unlock()
}

func (s *replaySession) connection(ctx context.Context) (*replayLink, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s.mu.Lock()
		link, changed := s.link, s.changed
		s.mu.Unlock()
		if link != nil && !link.dead.Load() {
			return link, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-changed:
		}
	}
}

func (s *replaySession) dataSent() {
	if s.remaining.Add(-1) == 0 {
		s.stopRetry()
	}
}

func (s *replaySession) close() {
	s.cancel()
	<-s.done
}

func (s *replaySession) run(release func()) {
	defer close(s.done)
	defer s.stopRetry()
	defer func() {
		if release != nil {
			release()
		}
		s.state("closed", 0, nil)
	}()
	attempt := 0
	for {
		if s.control.waitUnpaused(s.retryCtx) != nil {
			return
		}
		attempt++
		s.state("connecting", attempt, nil)
		conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(s.retryCtx, "tcp", s.address)
		if err != nil {
			if s.retryCtx.Err() != nil {
				return
			}
			s.state("retrying", attempt, err)
			if !waitReconnect(s.retryCtx) {
				return
			}
			continue
		}
		link := &replayLink{conn: conn}
		s.setLink(link)
		s.state("connected", attempt, nil)
		release()
		release = nil
		stopClose := context.AfterFunc(s.ctx, link.close)
		_, err = io.Copy(io.Discard, conn)
		stopClose()
		link.close()
		s.setLink(nil)
		if s.ctx.Err() != nil || s.remaining.Load() == 0 {
			return
		}
		release = s.control.hold()
		if err == nil {
			err = io.EOF
		}
		s.state("disconnected", 0, err)
		attempt = 0
		if !waitReconnect(s.retryCtx) {
			return
		}
	}
}

func (s *replaySession) write(ctx context.Context, offset time.Duration, payload []byte, sent *atomic.Int64) error {
	for len(payload) > 0 {
		link, err := s.connection(ctx)
		if err != nil {
			return err
		}
		var n int
		var writeErr error
		err = s.control.perform(ctx, offset, func() {
			if link.dead.Load() {
				writeErr = net.ErrClosed
				return
			}
			if writeErr = link.conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); writeErr != nil {
				return
			}
			n, writeErr = link.conn.Write(payload)
		})
		if err != nil {
			return err
		}
		// Write can report both bytes and an error. Keep only its unwritten suffix.
		if n > 0 {
			payload = payload[n:]
			sent.Add(int64(n))
		}
		if writeErr != nil || n == 0 {
			link.close()
		}
	}
	return nil
}

// A peer that accepts and immediately resets connections must not create a
// busy reconnect loop. Both refused dials and disconnected sockets back off.
func waitReconnect(ctx context.Context) bool {
	timer := time.NewTimer(reconnectInterval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
	}
}
