package capture

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"positioning/tcp-recorder/internal/recording"
)

func TestRollSavesRawWithoutAnalysisOrRestartingCollector(t *testing.T) {
	root := t.TempDir()
	r, err := recording.New(root, 5000, "netsh")
	if err != nil {
		t.Fatal(err)
	}
	r.Note = "长时间采集"
	r.GroupID = r.ID
	r.Segment = 1
	if err := os.WriteFile(filepath.Join(r.Directory, "capture.etl"), []byte("first raw bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	h := &Handle{Recording: r, owned: true, rawDirectory: r.Directory, published: map[string]bool{}, config: Config{Engine: "netsh", Root: root, Port: 5000, RollInterval: time.Minute}}
	switches := 0
	next, err := h.rollUsing(context.Background(), func(old, new string) error {
		switches++
		if old != r.Directory {
			t.Fatal(old)
		}
		return os.WriteFile(filepath.Join(new, "capture.etl"), []byte("second raw bytes"), 0600)
	})
	if err != nil {
		t.Fatal(err)
	}
	if switches != 1 || h.Active() || !next.Active() {
		t.Fatal("collector ownership was not transferred")
	}
	if r.Status != "saved" || len(r.RawFiles) != 1 || len(r.CaptureFiles) != 0 || r.RawBytes != 15 || next.Recording.Segment != 2 || next.Recording.Note != r.Note || next.Recording.GroupID != r.ID {
		t.Fatalf("%+v %+v", r, next.Recording)
	}
	for _, name := range []string{"events.tcr", "analysis.log", "traffic.pcapng"} {
		if _, err := os.Stat(filepath.Join(r.Directory, name)); !os.IsNotExist(err) {
			t.Fatal("ran analysis while saving", name)
		}
	}
	if _, err := os.Stat(filepath.Join(next.Recording.Directory, "capture.etl")); err != nil {
		t.Fatal("next capture file missing", err)
	}
}

func TestFailedRollKeepsControlOfOriginalCapture(t *testing.T) {
	root := t.TempDir()
	r, _ := recording.New(root, 5000, "pktmon")
	h := &Handle{Recording: r, owned: true, rawDirectory: r.Directory, config: Config{Engine: "pktmon", Root: root, Port: 5000, RollInterval: time.Minute}}
	next, err := h.rollUsing(context.Background(), func(string, string) error { return os.ErrPermission })
	if err == nil || next != nil || !h.Active() {
		t.Fatal("failed switch lost ownership", next, err)
	}
}

func TestDumpcapRollPublishesOnlyClosedFiles(t *testing.T) {
	root := t.TempDir()
	r, _ := recording.New(root, 5000, "dumpcap")
	r.GroupID = r.ID
	r.Segment = 1
	first := "capture_00001_20261201120000.pcapng"
	second := "capture_00002_20261201120100.pcapng"
	for _, name := range []string{first, second} {
		if err := os.WriteFile(filepath.Join(r.Directory, name), []byte("raw capture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	h := &Handle{Recording: r, owned: true, rawDirectory: r.Directory, published: map[string]bool{}, config: Config{Engine: "dumpcap", Root: root, Port: 5000, RollInterval: time.Minute}}
	next, err := h.rollUsing(context.Background(), func(string, string) error { t.Fatal("restarted native collector"); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if !CanPrepare(*r) {
		t.Fatal("saved dumpcap part cannot be selected for analysis")
	}
	if len(r.RawFiles) != 1 || r.RawFiles[0] != first {
		t.Fatal("published the active file", r.RawFiles)
	}
	files, err := next.rawFiles()
	if err != nil || len(files) != 1 || filepath.Base(files[0]) != second {
		t.Fatal(files, err)
	}
	if err := next.saveRaw(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(next.Recording.Directory, second)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(r.Directory, first)); err != nil {
		t.Fatal("previous segment lost", err)
	}
}

func TestRawSavePreservesOriginalAndCanBePreparedLater(t *testing.T) {
	r, _ := recording.New(t.TempDir(), 5000, "pktmon")
	name := filepath.Join(r.Directory, "capture1.etl")
	os.WriteFile(name, []byte("raw etl"), 0600)
	h := &Handle{Recording: r, rawDirectory: r.Directory, config: Config{Engine: "pktmon"}}
	if err := h.saveRaw(); err != nil {
		t.Fatal(err)
	}
	if r.Status != "saved" || !CanPrepare(*r) || len(r.CaptureFiles) != 0 {
		t.Fatal(r)
	}
	b, _ := os.ReadFile(name)
	if string(b) != "raw etl" {
		t.Fatal("raw mutated")
	}
	entries, _ := os.ReadDir(r.Directory)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "analysis-") {
			t.Fatal("automatic report", e.Name())
		}
	}
}

func TestStopDoesNotLaunchConversionOrAnalysis(t *testing.T) {
	for _, engine := range []string{"netsh", "pktmon"} {
		t.Run(engine, func(t *testing.T) {
			r, _ := recording.New(t.TempDir(), 5000, engine)
			os.WriteFile(filepath.Join(r.Directory, "capture.etl"), []byte("original trace"), 0600)
			h := &Handle{Recording: r, owned: true, rawDirectory: r.Directory, config: Config{Engine: engine, Port: 5000, Tools: "does-not-exist"}}
			var calls []string
			h.runner = func(_ context.Context, tool string, args ...string) (string, error) {
				calls = append(calls, filepath.Base(tool)+" "+strings.Join(args, " "))
				if strings.Contains(strings.ToLower(tool), "tshark") || strings.Contains(tool, "etl2pcapng") || strings.Contains(tool, "mergecap") {
					t.Fatal("automatic analysis", tool)
				}
				return "stopped", nil
			}
			if err := h.Stop(context.Background()); err != nil {
				t.Fatal(err, calls)
			}
			if h.Active() || r.Status != "saved" || len(r.RawFiles) != 1 || len(r.CaptureFiles) != 0 {
				t.Fatal(r)
			}
			if _, err := os.Stat(filepath.Join(r.Directory, "events.tcr")); !os.IsNotExist(err) {
				t.Fatal("built replay at save")
			}
		})
	}
}

func TestPktmonPartNumbersSortNaturally(t *testing.T) {
	r, _ := recording.New(t.TempDir(), 5000, "pktmon")
	for _, n := range []string{"capture1.etl", "capture2.etl", "capture10.etl"} {
		os.WriteFile(filepath.Join(r.Directory, n), []byte("raw"), 0600)
	}
	h := &Handle{Recording: r, rawDirectory: r.Directory, config: Config{Engine: "pktmon"}}
	files, err := h.rawFiles()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(files[2]) != "capture10.etl" || filepath.Base(files[1]) != "capture2.etl" {
		t.Fatal(files)
	}
}

func TestManualConversionTouchesOnlySelectedRecordAndDoesNotBuildReplay(t *testing.T) {
	root := t.TempDir()
	selected, _ := recording.New(root, 5000, "pktmon")
	other, _ := recording.New(root, 5000, "pktmon")
	for _, r := range []*recording.Recording{selected, other} {
		r.Status = "saved"
		r.RawFiles = []string{"capture1.etl"}
		os.WriteFile(filepath.Join(r.Directory, r.RawFiles[0]), []byte("original raw"), 0600)
		r.Save()
	}
	calls := 0
	execute := func(_ context.Context, tool string, args ...string) (string, error) {
		calls++
		switch filepath.Base(tool) {
		case "pktmon.exe":
			if args[0] != "etl2pcap" || args[1] != filepath.Join(selected.Directory, "capture1.etl") {
				t.Fatal("converted other data", args)
			}
			dummyPCAPNG(t, args[3])
		case "mergecap.exe":
			dummyPCAPNG(t, args[1])
		default:
			t.Fatal("ran automatic report or replay analysis", tool)
		}
		return "ok", nil
	}
	if err := ensureCaptureUsing(context.Background(), "tools", selected, nil, execute); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || selected.Status != "saved" || len(selected.CaptureFiles) != 1 {
		t.Fatal(calls, selected)
	}
	for _, r := range []*recording.Recording{selected, other} {
		if _, err := os.Stat(filepath.Join(r.Directory, "events.tcr")); !os.IsNotExist(err) {
			t.Fatal("unexpected replay generation")
		}
		b, _ := os.ReadFile(filepath.Join(r.Directory, "capture1.etl"))
		if string(b) != "original raw" {
			t.Fatal("source modified")
		}
	}
	if _, err := os.Stat(filepath.Join(other.Directory, "traffic.pcapng")); !os.IsNotExist(err) {
		t.Fatal("processed unselected record")
	}
}
