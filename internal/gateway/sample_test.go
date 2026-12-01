package gateway

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

func TestReadFilesKeepsProtocolFrameAcrossPCAPAndPCAPNG(t *testing.T) {
	const port = 7115
	const src, dst = "192.0.2.2", "192.0.2.1"
	local := map[netip.Addr]bool{netip.MustParseAddr(dst): true}
	first := wrap(rFrame(0x12345607), 1)
	second := wrap(rFrame(0x12345608), 1)
	var pcap, ng bytes.Buffer
	old := pcapgo.NewWriter(&pcap)
	if err := old.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	writer, err := pcapgo.NewNgWriter(&ng, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	type recordWriter interface {
		WritePacket(gopacket.CaptureInfo, []byte) error
	}
	add := func(w recordWriter, seq uint32, when int, targetPort uint16, targetIP string, payload []byte) {
		t.Helper()
		packet := tcpPacket(t, seq, false, targetPort, src, targetIP, payload)
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: at.Add(time.Duration(when) * time.Second), CaptureLength: len(packet), Length: len(packet)}, packet); err != nil {
			t.Fatal(err)
		}
	}
	add(old, 100, 0, port, dst, first[:12])
	add(writer, 112, 1, port, dst, first[12:])
	add(writer, 100, 1, port, dst, first) // Duplicate must not increment cards.
	add(writer, 100+uint32(len(first)), 2, port, dst, second)
	add(writer, 100, 500, port+1, dst, first)
	add(writer, 100, 500, port, "192.0.2.99", first)
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	paths := []string{filepath.Join(directory, "first.pcap"), filepath.Join(directory, "second.pcapng")}
	for i, data := range [][]byte{pcap.Bytes(), ng.Bytes()} {
		if err := os.WriteFile(paths[i], data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	var progress []string
	sample, err := ReadFiles(context.Background(), paths, port, local, func(s string) { progress = append(progress, s) })
	if err != nil {
		t.Fatal(err)
	}
	if len(sample.Report.Gateways) != 1 || sample.Report.Gateways[0].Modules != [2]uint64{1, 1} || sample.Report.Gateways[0].FirstFrame != string(first) || sample.Report.TCPGaps != 0 || sample.Duration != 2*time.Second {
		t.Fatalf("bad file integration: %+v %+v", sample, sample.Report)
	}
	if len(progress) < 2 || !strings.Contains(progress[1], "2/2") {
		t.Fatalf("missing streaming progress: %v", progress)
	}
	// Match the original direct Session API exactly, including duplicates,
	// direction filtering, identity and retained first-frame bytes.
	direct := NewSession(port, local)
	if err := direct.ReadCapture(context.Background(), bytes.NewReader(pcap.Bytes())); err != nil {
		t.Fatal(err)
	}
	if err := direct.ReadCapture(context.Background(), bytes.NewReader(ng.Bytes())); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(sample.Report, direct.Finish(0)) {
		t.Fatal("integrated result differs from original parser")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ReadFiles(ctx, paths, port, local, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled analysis: %v", err)
	}
	if _, err := ReadFiles(context.Background(), nil, port, nil, nil); err == nil {
		t.Fatal("accepted empty selection")
	}
	if _, err := ReadFiles(context.Background(), paths, 0, nil, nil); err == nil {
		t.Fatal("accepted port zero")
	}
	if err := os.WriteFile(paths[1], []byte("broken capture"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFiles(context.Background(), paths, port, local, nil); err == nil {
		t.Fatal("silently accepted a corrupt capture")
	}
}

func TestStatusShowsIncompleteAndUnsupportedData(t *testing.T) {
	value := Status(&Sample{Report: &Report{TCPGaps: 1, MissingTCPBytes: 7, CaptureDropped: 2, EncryptedOuterFrames: 3, BadOuterFrames: 1, BadOuterTail: 1, PartialOuterFrames: 1, Gateways: []*Gateway{{BadInnerFrames: 1, UnknownBytes: 9}}}, Warning: "adapter interrupted"})
	for _, want := range []string{"可能不完整", "TCP 缺口 1", "缺失字节 7", "抓包丢失 2", "加密上报未统计 3", "残缺外帧 1", "帧尾 1", "未计入内帧 1", "9 字节", "adapter interrupted"} {
		if !strings.Contains(value, want) {
			t.Errorf("missing %q in %s", want, value)
		}
	}
	if value := Status(&Sample{Report: &Report{}}); !strings.Contains(value, "未识别到网关") || strings.Contains(value, "正常") {
		t.Fatalf("empty capture looks healthy: %s", value)
	}
}
