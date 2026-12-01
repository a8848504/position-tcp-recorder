package main

import (
	"context"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"positioning/tcp-recorder/internal/gateway"
)

func TestNativeGatewayResultsAndRawFrame(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	common := struct{ Size, Classes uint32 }{8, 1 | 8 | 0x20}
	syscall.NewLazyDLL("comctl32.dll").NewProc("InitCommonControlsEx").Call(uintptr(unsafe.Pointer(&common)))
	host, _, _ := createWindow.Call(0, uintptr(unsafe.Pointer(wide("STATIC"))), 0, 0, 0, 0, 980, 798, 0, 0, 0, 0)
	if host == 0 {
		t.Fatal("create host")
	}
	defer call("DestroyWindow", host)
	a := &application{window: host, controls: map[int]uintptr{}, queue: make(chan func(), 100), scale: 1, root: t.TempDir(), tools: "test-tools"}
	a.instance, _, _ = kernel32.NewProc("GetModuleHandleW").Call(0)
	a.font, _, _ = gdi32.NewProc("GetStockObject").Call(17)
	previousApp := currentApp
	currentApp = a
	defer func() { currentApp = previousApp }()
	a.makeUI()
	a.selectPage(pageGateway)
	if send(a.controls[idGatewayMode], 0x0147, 0, 0) != 0 || call("IsWindowEnabled", a.controls[idGatewayRecord]) != 0 {
		t.Fatal("invalid initial gateway controls")
	}
	frame := "ETHE\x9c\x40\x02\x01" + strings.Repeat("\xCD", 40000) + strings.Repeat("\x02", 12) + "\x17M"
	first := &gateway.Gateway{ID: "G1", MAC: "02:00:00:00:00:01", Address: "192.0.2.1:7115", DeviceTypes: []int{1, 6}, Modules: [2]uint64{100, 60}, Channels: [16]uint64{100, 0, 0, 0, 0, 0, 0, 0, 60}, UniqueCards: 2, FirstFrame: frame}
	second := &gateway.Gateway{ID: "G2", MAC: "02:00:00:00:00:02", SIMHex: "0123456789AB", DeviceTypes: []int{12}, Modules: [2]uint64{100, 59}}
	show := func(gs ...*gateway.Gateway) {
		a.showGatewaySample(&gateway.Sample{Report: &gateway.Report{Gateways: gs}})
	}
	show(first, second)
	if send(a.gatewayList, lvmFirst+4, 0, 0) != 2 {
		t.Fatal("missing gateway rows")
	}
	for i, want := range []gatewayCells{
		{"02:00:00:00:00:01", "192.0.2.1:7115", "", "0x01, 0x06", "100", "60", "40.0%", "正常", "查看"},
		{"02:00:00:00:00:02", "", "0123456789AB", "0x0C", "100", "59", "41.0%", "异常", ""},
	} {
		for col, value := range want {
			var buffer [128]uint16
			cell := listItem{SubItem: int32(col), Text: &buffer[0], TextMax: int32(len(buffer))}
			send(a.gatewayList, lvmFirst+115, uintptr(i), uintptr(unsafe.Pointer(&cell)))
			if got := syscall.UTF16ToString(buffer[:]); got != value {
				t.Fatalf("row %d col %d = %q, want %q", i, col, got, value)
			}
		}
	}
	if got := windowText(a.controls[244]); !strings.Contains(got, "去重卡数 2") || !strings.Contains(got, "8: 60") {
		t.Fatalf("channel detail missing: %s", got)
	}
	for i, color := range []uint32{normalColor, abnormalColor} {
		draw := listCustomDraw{header: notifyHeader{Window: a.gatewayList, ID: idGatewayList, Code: ^uint32(11)}, stage: 0x30001, item: uintptr(i), subItem: conclusionColumn}
		var pin runtime.Pinner
		pin.Pin(&draw)
		result := windowProcedure(host, 0x004E, 0, uintptr(unsafe.Pointer(&draw)))
		pin.Unpin()
		if result != 2 || draw.textColor != color {
			t.Fatalf("row %d draw color %#x, want %#x", i, draw.textColor, color)
		}
	}
	assertGatewayRawFrameDialog(t, a, frame)
	show(second)
	if len(a.gatewayRows) != 1 || send(a.gatewayList, lvmFirst+4, 0, 0) != 1 {
		t.Fatal("stale rows retained")
	}
	show()
	if send(a.gatewayList, lvmFirst+4, 0, 0) != 0 {
		t.Fatal("gateway list not cleared")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.cancel = cancel
	a.begin("gateway-processing", "processing")
	if call("IsWindowEnabled", a.controls[idStart]) != 0 || call("IsWindowEnabled", a.controls[idGatewayStop]) == 0 {
		t.Fatal("task controls not mutually exclusive")
	}
	a.stopGateway()
	if ctx.Err() != context.Canceled {
		t.Fatal("stop did not cancel gateway analysis")
	}
	// Stopping early closes the sampler signal exactly once.
	a.gatewayStop = make(chan struct{})
	a.gatewayStopRequested = false
	a.begin("gateway-sampling", "sampling")
	a.stopGateway()
	a.stopGateway()
	select {
	case <-a.gatewayStop:
	default:
		t.Fatal("sampler not stopped")
	}
}

func assertGatewayRawFrameDialog(t *testing.T, a *application, frame string) {
	t.Helper()
	bounds := [4]int32{0, rawFrameColumn}
	if send(a.gatewayList, lvmFirst+56, 0, uintptr(unsafe.Pointer(&bounds[0]))) == 0 {
		t.Fatal("no raw frame cell")
	}
	click := listClick{header: notifyHeader{Window: a.gatewayList, ID: idGatewayList, Code: ^uint32(1)}, position: [2]int32{(bounds[0] + bounds[2]) / 2, (bounds[1] + bounds[3]) / 2}}
	var pin runtime.Pinner
	pin.Pin(&click)
	windowProcedure(a.window, 0x004E, 0, uintptr(unsafe.Pointer(&click)))
	pin.Unpin()
	if len(a.queue) != 1 {
		t.Fatal("raw-frame click did not queue a dialog")
	}
	var opened bool
	timerProc := syscall.NewCallback(func(_ uintptr, _ uint32, _ uintptr, _ uint32) uintptr {
		popup := call("FindWindowW", 0, uintptr(unsafe.Pointer(wide(rawDialogTitle))))
		if popup == 0 {
			return 0
		}
		opened = true
		edit := call("GetDlgItem", popup, rawFrameEdit)
		if got, want := call("GetWindowTextLengthW", edit), len(rawFrameHex(frame)); int(got) != want {
			t.Errorf("raw frame length %d, want %d", got, want)
		}
		if got := windowText(edit); !strings.HasPrefix(got, "45 54 48 45 9C 40 02 01 CD CD") {
			t.Errorf("unexpected raw frame: %.80s", got)
		}
		call("PostMessageW", popup, 0x0010, 0, 0)
		return 0
	})
	timer := call("SetTimer", a.window, 1, 30, timerProc)
	if timer == 0 {
		t.Fatal("no raw dialog timer")
	}
	defer call("KillTimer", a.window, timer)
	windowProcedure(a.window, wmApp, 0, 0)
	if !opened {
		t.Fatal("raw frame dialog did not open")
	}
}

func TestModuleConclusionThreshold(t *testing.T) {
	for _, tc := range []struct {
		first, second uint64
		want          string
	}{
		{0, 0, "正常"}, {17, 17, "正常"}, {0, 1, "异常"}, {100, 61, "正常"},
		{100, 60, "正常"}, {100, 59, "异常"}, {59, 100, "异常"}, {3, 2, "正常"}, {3, 1, "异常"},
		{^uint64(0), 11068046444225730969, "正常"}, {^uint64(0), 11068046444225730968, "异常"},
	} {
		if got := moduleConclusion(tc.first, tc.second); got != tc.want {
			t.Errorf("%d/%d: %s, want %s", tc.first, tc.second, got, tc.want)
		}
	}
}
