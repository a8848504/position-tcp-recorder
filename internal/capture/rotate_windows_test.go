package capture

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"
)

func TestETWPropertiesABI(t *testing.T) {
	if unsafe.Sizeof(traceWnode{}) != 48 || unsafe.Sizeof(traceProperties{}) != 120 || unsafe.Offsetof(traceProperties{}.FileOffset) != 112 {
		t.Fatal("ETW ABI mismatch")
	}
}

// Opt-in: exercises both real Windows system collectors and switches their
// output file while their provider session remains running. No GUI automation.
func TestSystemTraceRotation(t *testing.T) {
	if os.Getenv("POSITION_TCP_SYSTEM_ROTATION") != "1" {
		t.Skip("system capture test not enabled")
	}
	for _, engine := range []string{"netsh", "pktmon"} {
		t.Run(engine, func(t *testing.T) {
			tools := t.TempDir()
			os.WriteFile(filepath.Join(tools, "etl2pcapng.exe"), []byte("not executed by raw capture"), 0600)
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			h, err := Start(ctx, Config{Engine: engine, Root: t.TempDir(), Tools: tools, Port: 5000, RollInterval: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			current := h
			defer func() {
				if current.Active() {
					if err := current.Stop(context.Background()); err != nil {
						t.Log(err)
					}
				}
			}()
			time.Sleep(300 * time.Millisecond)
			next, err := h.Roll(ctx)
			if next != nil {
				current = next
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(h.Recording.RawFiles) == 0 || h.Recording.Status != "saved" || !next.Active() {
				t.Fatal("raw part not committed")
			}
			time.Sleep(300 * time.Millisecond)
			if err := next.Stop(ctx); err != nil {
				t.Fatal(err)
			}
			if next.Recording.Status != "saved" || len(next.Recording.CaptureFiles) != 0 {
				t.Fatal("stop analyzed automatically")
			}
		})
	}
}
