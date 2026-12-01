package main

import (
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"positioning/tcp-recorder/internal/gateway"
	"positioning/tcp-recorder/internal/recording"
)

// Render only our test window into a memory bitmap. No desktop capture, input
// automation, system collector, network, or user recording directory is needed.
func renderClient(t *testing.T, a *application) *image.RGBA {
	t.Helper()
	var client rect
	call("GetClientRect", a.window, uintptr(unsafe.Pointer(&client)))
	w, h := int(client.Right), int(client.Bottom)
	dc, _, _ := gdi32.NewProc("CreateCompatibleDC").Call(0)
	if dc == 0 {
		t.Fatal("create render DC")
	}
	defer gdi32.NewProc("DeleteDC").Call(dc)
	header := struct {
		size          uint32
		width, height int32
		planes, bits  uint16
		extra         [6]uint32
	}{size: 40, width: int32(w), height: -int32(h), planes: 1, bits: 32}
	var pixels *byte
	bitmap, _, _ := gdi32.NewProc("CreateDIBSection").Call(dc, uintptr(unsafe.Pointer(&header)), 0, uintptr(unsafe.Pointer(&pixels)), 0, 0)
	if bitmap == 0 || pixels == nil {
		t.Fatal("create render bitmap")
	}
	defer gdi32.NewProc("DeleteObject").Call(bitmap)
	old, _, _ := selectObject.Call(dc, bitmap)
	defer selectObject.Call(dc, old)
	send(a.window, 0x0317, dc, 0x1c) // WM_PRINT: client, background and child controls.
	gdi32.NewProc("GdiFlush").Call()
	bgra := unsafe.Slice(pixels, w*h*4)
	im := image.NewRGBA(image.Rect(0, 0, w, h))
	for i := 0; i < len(bgra); i += 4 {
		im.Pix[i], im.Pix[i+1], im.Pix[i+2], im.Pix[i+3] = bgra[i+2], bgra[i+1], bgra[i], 255
	}
	return im
}

func TestNativeThemeRendering(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	common := struct{ Size, Classes uint32 }{8, 1 | 8 | 0x20}
	syscall.NewLazyDLL("comctl32.dll").NewProc("InitCommonControlsEx").Call(uintptr(unsafe.Pointer(&common)))
	instance, _, _ := kernel32.NewProc("GetModuleHandleW").Call(0)
	name := wide("PositionTCPThemeTest")
	class := windowClass{Size: uint32(unsafe.Sizeof(windowClass{})), Procedure: wndProc, Instance: instance, ClassName: name}
	if call("RegisterClassExW", uintptr(unsafe.Pointer(&class))) == 0 {
		t.Fatal("register render window")
	}
	defer call("UnregisterClassW", uintptr(unsafe.Pointer(name)), instance)
	for _, scale := range []float64{1, 0.85} {
		t.Run(fmt.Sprintf("%.0f-percent", 100*scale), func(t *testing.T) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			a := &application{instance: instance, scale: scale, controls: map[int]uintptr{}, queue: make(chan func(), 100), tools: "test", root: t.TempDir()}
			a.colors = defaultPalette()
			a.fonts = a.newFonts()
			a.font = a.fonts.body
			defer a.fonts.close()
			prev := currentApp
			currentApp = a
			defer func() { currentApp = prev }()
			a.window, _, _ = createWindow.Call(0, uintptr(unsafe.Pointer(name)), 0, 0x82000000, 0, 0, uintptr(a.px(960)), uintptr(a.px(764)), 0, 0, instance, 0)
			if a.window == 0 {
				t.Fatal("create render window")
			}
			defer call("DestroyWindow", a.window)
			a.makeUI()
			// The native combo box paints its selected text only on a visible window.
			// Keep the test window offscreen and inactive.
			call("SetWindowPos", a.window, 0, ^uintptr(4095), ^uintptr(4095), 0, 0, 0x55)
			call("UpdateWindow", a.window)
			tabs := a.controls[idTabs]
			call("SetFocus", tabs)
			send(tabs, 0x100, 0x27, 0) // WM_KEYDOWN / VK_RIGHT
			if a.page != pageReplay {
				t.Fatal("right arrow did not activate replay")
			}
			send(tabs, 0x100, 0x25, 0) // VK_LEFT
			if a.page != pageCapture {
				t.Fatal("left arrow did not restore capture")
			}
			for id, want := range map[int]string{idEngine: "系统免安装（推荐）", idSpeed: "1", idGatewayMode: "系统免安装采样"} {
				if got := windowText(a.controls[id]); got != want {
					t.Fatalf("combo %d shows %q, want %q", id, got, want)
				}
			}
			a.refresh()
			text(a.status, "准备就绪。输入接收端口，点击“开始抓包”。")
			record, err := recording.New(a.root, 7115, "pktmon")
			if err != nil {
				t.Fatal(err)
			}
			record.Note = "网关上报周期核对"
			record.Status = "ready"
			record.Started = time.Date(2026, 11, 27, 9, 15, 0, 0, time.Local)
			record.DurationNS = int64(60 * time.Second)
			record.Bytes = 196608
			record.Name = record.Started.Format("2006-01-02 15:04:05")
			record.CaptureFiles = []string{"sample.pcapng"}
			record.Sessions = []recording.Session{{ID: 1}}
			if err := record.Save(); err != nil {
				t.Fatal(err)
			}
			a.appendLog("内置组件已就绪")
			a.refresh()
			a.selectRecording(record.ID)
			a.showGatewaySample(&gateway.Sample{Report: &gateway.Report{Gateways: []*gateway.Gateway{
				{MAC: "02:00:00:00:00:01", ID: "GW-01", Address: "192.0.2.10:7115", DeviceTypes: []int{6}, Modules: [2]uint64{128, 120}, UniqueCards: 31, FirstFrame: "ETHE0001"},
				{MAC: "02:00:00:00:00:02", ID: "GW-02", Address: "192.0.2.11:7115", DeviceTypes: []int{6}, Modules: [2]uint64{96, 45}, UniqueCards: 18},
			}}})
			for _, page := range []int{pageCapture, pageReplay, pageGateway} {
				a.selectPage(page)
				if page == pageGateway {
					text(a.status, "采样 60 秒 · 目标端口 TCP 包 68 · 网关 2")
				}
				im := renderClient(t, a)
				if dest := os.Getenv("POSITION_TCP_UI_PREVIEWS"); dest != "" {
					if err := os.MkdirAll(dest, 0700); err != nil {
						t.Fatal(err)
					}
					path := filepath.Join(dest, fmt.Sprintf("%s-%d.png", []string{"capture", "replay", "gateway"}[page-1], a.px(100)))
					f, err := os.Create(path)
					if err != nil {
						t.Fatal(err)
					}
					err = png.Encode(f, im)
					closeErr := f.Close()
					if err != nil || closeErr != nil {
						t.Fatalf("save preview: %v %v", err, closeErr)
					}
				}
				var tab rect
				if send(tabs, 0x130a, uintptr(page-1), uintptr(unsafe.Pointer(&tab))) == 0 {
					t.Fatal("missing tab bounds")
				}
				// Sample inside the selected tab, away from both its native border and glyphs.
				tx, ty := a.px(20)+int(tab.Left)+a.px(16), a.px(82)+int(tab.Top+tab.Bottom)/2
				pixel := im.RGBAAt(tx, ty)
				if got := colorRef(pixel.R) | colorRef(pixel.G)<<8 | colorRef(pixel.B)<<16; got != a.mode(page).solid {
					t.Errorf("tab %d fill at %d,%d = %06x, want %06x", page, tx, ty, got, a.mode(page).solid)
				}
				for _, sample := range []struct {
					x, y int
					want colorRef
				}{
					{4, 4, a.colors.header}, {10, 540, a.colors.canvas}, {22, 672, a.colors.status},
					{22, 725, a.colors.console}, {23, 144, a.mode(page).solid},
				} {
					c := im.RGBAAt(a.px(sample.x), a.px(sample.y))
					got := colorRef(c.R) | colorRef(c.G)<<8 | colorRef(c.B)<<16
					if got != sample.want {
						t.Errorf("page %d at %d,%d color %06x, want %06x", page, sample.x, sample.y, got, sample.want)
					}
				}
			}
		})
	}
}
