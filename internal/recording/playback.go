package recording

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// ReplayControl freezes the common timeline for every replay connection.
// Its zero value is ready to use. Pause returns after any current socket
// operation completes; bytes already handed to TCP cannot be recalled.
type ReplayControl struct {
	mu               sync.RWMutex
	changed          chan struct{}
	anchor, frozenAt time.Time
	frozenFor        time.Duration
	holds            int
	paused, active   bool
	pausedSnapshot   atomic.Bool
}

func (c *ReplayControl) signal() {
	if c.changed != nil {
		close(c.changed)
	}
	c.changed = make(chan struct{})
}

func (c *ReplayControl) start() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active {
		return fmt.Errorf("回放控制器正在使用中")
	}
	c.active = true
	c.anchor = time.Now()
	c.frozenFor = 0
	if c.paused {
		c.frozenAt = c.anchor
	}
	c.signal()
	return nil
}

func (c *ReplayControl) finish() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active = false
	c.signal()
}

func (c *ReplayControl) Pause() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.paused {
		return false
	}
	if c.holds == 0 {
		c.frozenAt = time.Now()
	}
	c.paused = true
	c.pausedSnapshot.Store(true)
	c.signal()
	return true
}

func (c *ReplayControl) Resume() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.paused {
		return false
	}
	c.paused = false
	if c.holds == 0 {
		c.frozenFor += time.Since(c.frozenAt)
	}
	c.pausedSnapshot.Store(false)
	c.signal()
	return true
}

func (c *ReplayControl) Paused() bool { return c.pausedSnapshot.Load() }

func (c *ReplayControl) wait(ctx context.Context, offset time.Duration) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		c.mu.RLock()
		paused, changed := c.paused || c.holds > 0, c.changed
		delay := offset - time.Since(c.anchor) + c.frozenFor
		c.mu.RUnlock()
		if paused {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-changed:
			}
			continue
		}
		if delay <= 0 {
			return ctx.Err()
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-changed:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// Keep the pause state stable across the socket operation. Multiple connection
// workers may run together, while Pause waits for all in-flight writes/dials.
func (c *ReplayControl) perform(ctx context.Context, offset time.Duration, fn func()) error {
	for {
		if err := c.wait(ctx, offset); err != nil {
			return err
		}
		c.mu.RLock()
		if c.paused || c.holds > 0 {
			c.mu.RUnlock()
			continue
		}
		if err := ctx.Err(); err != nil {
			c.mu.RUnlock()
			return err
		}
		fn()
		c.mu.RUnlock()
		return nil
	}
}

// A reconnect hold is independent of the user's pause. Count their union once,
// and keep the shared timeline frozen until every reconnect has completed.
func (c *ReplayControl) hold() func() {
	c.mu.Lock()
	if !c.paused && c.holds == 0 {
		c.frozenAt = time.Now()
	}
	c.holds++
	c.signal()
	c.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.holds--
			if !c.paused && c.holds == 0 {
				c.frozenFor += time.Since(c.frozenAt)
			}
			c.signal()
		})
	}
}

// Connection recovery ignores other reconnect holds, but respects manual pause.
func (c *ReplayControl) waitUnpaused(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		c.mu.RLock()
		paused, changed := c.paused, c.changed
		c.mu.RUnlock()
		if !paused {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
}
