package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"positioning/tcp-recorder/internal/recording"
)

func TestNativeTabsPreserveSelectionAndRequireSelectedRecord(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	common := struct{ Size, Classes uint32 }{8, 1 | 8 | 0x20}
	// Load the same native controls as the application, with no browser runtime.
	comctl := syscall.NewLazyDLL("comctl32.dll")
	comctl.NewProc("InitCommonControlsEx").Call(uintptr(unsafe.Pointer(&common)))
	a := &application{controls: map[int]uintptr{}, queue: make(chan func(), 100), scale: 1, root: t.TempDir(), tools: "test-tools"}
	a.instance, _, _ = kernel32.NewProc("GetModuleHandleW").Call(0)
	a.font, _, _ = gdi32.NewProc("GetStockObject").Call(17)
	className := wide("PositionTCPLayoutTest")
	class := windowClass{Size: uint32(unsafe.Sizeof(windowClass{})), Procedure: wndProc, Instance: a.instance, Background: 6, ClassName: className}
	if call("RegisterClassExW", uintptr(unsafe.Pointer(&class))) == 0 {
		t.Fatal("register window")
	}
	defer user32.NewProc("UnregisterClassW").Call(uintptr(unsafe.Pointer(className)), a.instance)
	a.window, _, _ = createWindow.Call(0, uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(wide("test"))), 0, 0, 0, 980, 798, 0, 0, a.instance, 0)
	if a.window == 0 {
		t.Fatal("create window")
	}
	defer call("DestroyWindow", a.window)
	a.makeUI()
	visible := func(id int) bool { return call("GetWindowLongPtrW", a.controls[id], ^uintptr(15))&0x10000000 != 0 } // GWL_STYLE = -16
	if send(a.controls[idTabs], 0x1304, 0, 0) != 3 || !visible(idStart) || visible(idReplay) {
		t.Fatal("capture tab not isolated")
	}
	if call("IsWindowEnabled", a.controls[idReport]) != 0 {
		t.Fatal("analysis enabled without selection")
	}
	r, _ := recording.New(a.root, 5000, "pktmon")
	r.Status = "saved"
	r.RawFiles = []string{"capture.etl"}
	r.Save()
	os.WriteFile(filepath.Join(r.Directory, "capture.etl"), []byte("raw"), 0600)
	a.refresh()
	a.selectRecording(r.ID)
	if a.selected() == nil || call("IsWindowEnabled", a.controls[idReport]) == 0 {
		t.Fatal("saved selection cannot be analyzed")
	}
	a.selectPage(pageReplay)
	if send(a.controls[idTabs], 0x130B, 0, 0) != 1 || visible(idStart) || visible(idReport) || !visible(idReplay) || !visible(idAnalyze) || a.selected() == nil || a.selected().ID != r.ID {
		t.Fatal("tab switch lost isolation or selection")
	}
	a.selectPage(pageGateway)
	if send(a.controls[idTabs], 0x130B, 0, 0) != 2 || !visible(idGatewayStart) || !visible(idGatewayList) || visible(idStart) || visible(idReplay) || visible(idList) || visible(idSelectedNote) || a.selected() == nil || a.selected().ID != r.ID {
		t.Fatal("gateway tab lost isolation or recording selection")
	}
	if call("IsWindowEnabled", a.controls[idGatewayRecord]) == 0 || !strings.Contains(windowText(a.controls[242]), "5000") {
		t.Fatal("selected recording not available for gateway analysis")
	}
	a.begin("capture", "capture in progress")
	if call("IsWindowEnabled", a.controls[idGatewayStart]) != 0 || call("IsWindowEnabled", a.controls[idGatewayRecord]) != 0 {
		t.Fatal("gateway analysis can overlap a running capture")
	}
	a.busy = ""
	a.selectPage(pageCapture)
	if !visible(idRolling) || visible(idHost) || !visible(idReport) {
		t.Fatal("capture controls not restored")
	}
	if _, err := os.Stat(filepath.Join(r.Directory, "events.tcr")); !os.IsNotExist(err) {
		t.Fatal("selection executed analysis")
	}
}
