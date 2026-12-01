package capture

import (
	"context"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
			tools := os.Getenv("POSITION_TCP_CAPTURE_TOOLS")
			realTools := tools != ""
			if !realTools {
				tools = t.TempDir()
				os.WriteFile(filepath.Join(tools, "etl2pcapng.exe"), []byte("not executed by raw capture"), 0600)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			h, err := Start(ctx, Config{Engine: engine, Root: t.TempDir(), Tools: tools, Port: 443, RollInterval: time.Second})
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
			var parts []*Handle
			for range 2 {
				if realTools {
					request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/zen", nil)
					if err != nil {
						t.Fatal(err)
					}
					response, err := (&http.Client{Timeout: 15 * time.Second}).Do(request)
					if err != nil {
						t.Fatal(err)
					}
					io.Copy(io.Discard, response.Body)
					response.Body.Close()
				}
				time.Sleep(300 * time.Millisecond)
				previous := current
				next, err := current.Roll(ctx)
				if next != nil {
					current = next
				}
				if err != nil {
					t.Fatal(err)
				}
				if len(previous.Recording.RawFiles) == 0 || previous.Recording.Status != "saved" || !current.Active() {
					t.Fatal("raw part not committed")
				}
				parts = append(parts, previous)
			}
			if realTools {
				request, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/zen", nil)
				response, err := (&http.Client{Timeout: 15 * time.Second}).Do(request)
				if err != nil {
					t.Fatal(err)
				}
				io.Copy(io.Discard, response.Body)
				response.Body.Close()
			}
			time.Sleep(300 * time.Millisecond)
			if err := current.Stop(ctx); err != nil {
				t.Fatal(err)
			}
			parts = append(parts, current)
			if current.Recording.Status != "saved" || len(current.Recording.CaptureFiles) != 0 {
				t.Fatal("stop analyzed automatically")
			}
			if realTools {
				for _, part := range parts {
					if err := EnsureCapture(ctx, tools, part.Recording, func(message string) { t.Log(message) }); err != nil {
						t.Fatal("saved part cannot be converted", err)
					}
					out, err := exec.CommandContext(ctx, filepath.Join(tools, "tshark.exe"), "-n", "-r", filepath.Join(part.Recording.Directory, part.Recording.CaptureFiles[0]), "-Y", "tcp.port == 443", "-T", "fields", "-e", "frame.number").CombinedOutput()
					if err != nil || strings.TrimSpace(string(out)) == "" {
						t.Fatalf("saved part has no TCP packets: %s %v", out, err)
					}
				}
			}

		})
	}
}
