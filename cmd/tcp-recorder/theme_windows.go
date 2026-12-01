package main

import "unsafe"

// Colors are specified in RGB order here; Win32 consumes COLORREF (BGR).
type colorRef uintptr

func rgb(hex uint32) colorRef {
	return colorRef((hex&0xff)<<16 | hex&0xff00 | hex>>16)
}

type modeColors struct{ solid, tint colorRef }

type desktopPalette struct {
	canvas, surface, ink, muted, line, disabled, disabledInk colorRef
	header, headerInk, headerMuted, console, consoleInk      colorRef
	accentInk, alert, alertTint, notice, status, statusInk   colorRef
	highContrast                                             bool
	modes                                                    [3]modeColors
}

func defaultPalette() desktopPalette {
	return desktopPalette{
		canvas: rgb(0xeaf1f5), surface: rgb(0xffffff), ink: rgb(0x19374a), muted: rgb(0x486373),
		line: rgb(0xc4d3da), disabled: rgb(0xeaf0f2), disabledInk: rgb(0x536976),
		header: rgb(0x14394a), headerInk: rgb(0xffffff), headerMuted: rgb(0xb6d6db),
		console: rgb(0x203e4d), consoleInk: rgb(0xd6ebef), accentInk: rgb(0xffffff),
		alert: rgb(0x963d38), alertTint: rgb(0xffefea), notice: rgb(0xffbba8),
		status: rgb(0xdaeee9), statusInk: rgb(0x194d47),
		modes: [3]modeColors{{rgb(0x087569), rgb(0xd9f1eb)}, {rgb(0x425da8), rgb(0xe7edff)}, {rgb(0x925214), rgb(0xffedd4)}},
	}
}

type highContrastInfo struct {
	size, flags uint32
	scheme      uintptr
}

func (a *application) refreshPalette() {
	hc := highContrastInfo{size: uint32(unsafe.Sizeof(highContrastInfo{}))}
	a.colors = defaultPalette()
	if call("SystemParametersInfoW", 0x42, uintptr(hc.size), uintptr(unsafe.Pointer(&hc)), 0) == 0 || hc.flags&1 == 0 {
		return
	}
	system := func(index uintptr) colorRef { return colorRef(call("GetSysColor", index)) }
	bg, fg, highlight, onHighlight := system(5), system(8), system(13), system(14)
	mode := modeColors{highlight, bg}
	a.colors = desktopPalette{
		highContrast: true, canvas: bg, surface: bg, ink: fg, muted: fg, line: fg, disabled: bg, disabledInk: system(17),
		header: bg, headerInk: fg, headerMuted: fg, console: bg, consoleInk: fg, accentInk: onHighlight,
		alert: fg, alertTint: bg, notice: fg, status: bg, statusInk: fg, modes: [3]modeColors{mode, mode, mode},
	}
}

const (
	idTitle          = 201
	idSubtitle       = 202
	idLibraryHeading = 204
	idStatusText     = 209
	idLogText        = 210
	idVersionText    = 221
	idUpdateNotice   = 222
)

const (
	idCaptureHeading = 250 + iota
	idReplayHeading
	idGatewayHeading
	idReportHeading
	idGatewayListHeading
	idChannelsHeading
	idStatusHeading
	idLogHeading
)

func (a *application) mode(page int) modeColors {
	if page < pageCapture || page > pageGateway {
		page = pageCapture
	}
	return a.colors.modes[page-1]
}

type uiFonts struct{ body, title, heading, small uintptr }

func (a *application) newFonts() uiFonts {
	create := func(size, weight int) uintptr {
		font, _, _ := gdi32.NewProc("CreateFontW").Call(uintptr(-a.px(size)), 0, 0, 0, uintptr(weight), 0, 0, 0, 1, 0, 0, 5, 0, uintptr(unsafe.Pointer(wide("Microsoft YaHei UI"))))
		return font
	}
	return uiFonts{create(15, 400), create(25, 700), create(16, 600), create(14, 400)}
}

func (f uiFonts) close() {
	for _, h := range []uintptr{f.body, f.title, f.heading, f.small} {
		if h != 0 {
			gdi32.NewProc("DeleteObject").Call(h)
		}
	}
}

func (a *application) controlFont(id int) uintptr {
	switch id {
	case idTitle:
		return a.fonts.title
	case idTabs, idLibraryHeading, idCaptureHeading, idReplayHeading, idReportHeading, idGatewayHeading, idGatewayListHeading, idChannelsHeading, idStatusHeading, idLogHeading:
		return a.fonts.heading
	case idSubtitle, idVersionText, idLogText, 215, 217, 218, 245:
		return a.fonts.small
	}
	return a.font
}

var (
	getStock           = gdi32.NewProc("GetStockObject")
	selectObject       = gdi32.NewProc("SelectObject")
	setBrushColor      = gdi32.NewProc("SetDCBrushColor")
	setPenColor        = gdi32.NewProc("SetDCPenColor")
	setTextColor       = gdi32.NewProc("SetTextColor")
	setBackgroundColor = gdi32.NewProc("SetBkColor")
	roundRect          = gdi32.NewProc("RoundRect")
	fillRect           = user32.NewProc("FillRect")
	drawText           = user32.NewProc("DrawTextW")
	dcBrush, _, _      = getStock.Call(18)
	dcPen, _, _        = getStock.Call(19)
)

func fill(dc uintptr, r rect, color colorRef) {
	setBrushColor.Call(dc, uintptr(color))
	fillRect.Call(dc, uintptr(unsafe.Pointer(&r)), dcBrush)
}

func rounded(dc uintptr, r rect, radius int, face, edge colorRef) {
	oldBrush, _, _ := selectObject.Call(dc, dcBrush)
	oldPen, _, _ := selectObject.Call(dc, dcPen)
	setBrushColor.Call(dc, uintptr(face))
	setPenColor.Call(dc, uintptr(edge))
	roundRect.Call(dc, uintptr(r.Left), uintptr(r.Top), uintptr(r.Right), uintptr(r.Bottom), uintptr(radius), uintptr(radius))
	selectObject.Call(dc, oldPen)
	selectObject.Call(dc, oldBrush)
}

func (a *application) box(x, y, w, h int) rect {
	return rect{int32(a.px(x)), int32(a.px(y)), int32(a.px(x + w)), int32(a.px(y + h))}
}

func (a *application) paintSurface(window, dc uintptr) {
	p := a.colors
	var client rect
	call("GetClientRect", window, uintptr(unsafe.Pointer(&client)))
	fill(dc, client, p.canvas)
	header := client
	header.Bottom = int32(a.px(76))
	fill(dc, header, p.header)
	// A four-bar signal mark stays crisp at each native DPI.
	rounded(dc, a.box(24, 16, 44, 44), a.px(12), p.modes[0].solid, p.modes[0].solid)
	for i, h := range []int{10, 20, 28, 16} {
		fill(dc, a.box(32+i*8, 38-h/2, 4, h), p.accentInk)
	}
	card := func(y, bottom int) { rounded(dc, a.box(20, y, 920, bottom-y), a.px(12), p.surface, p.line) }
	card(124, 254)
	fill(dc, a.box(21, 136, 4, 20), a.mode(a.page).solid)
	switch a.page {
	case pageReplay:
		card(262, 640)
	case pageGateway:
		card(262, 490)
		card(498, 640)
	default:
		card(262, 534)
		card(542, 640)
	}
	rounded(dc, a.box(20, 648, 920, 48), a.px(10), p.status, p.status)
	rounded(dc, a.box(20, 702, 920, 54), a.px(10), p.console, p.console)
}

func (a *application) controlColors(dc, control uintptr) uintptr {
	id := int(call("GetDlgCtrlID", control))
	p := a.colors
	fg, bg := p.ink, p.surface
	switch id {
	case idTitle:
		fg, bg = p.headerInk, p.header
	case idSubtitle, idVersionText:
		fg, bg = p.headerMuted, p.header
	case idUpdateNotice:
		fg, bg = p.notice, p.header
	case idStatusHeading, idStatusText:
		fg, bg = p.statusInk, p.status
	case idLogHeading, idLogText:
		fg, bg = p.consoleInk, p.console
	case idCaptureHeading, idReplayHeading, idGatewayHeading:
		fg = a.mode(a.page).solid
	case 205, 215, 217, 218, 242, 243, 245:
		fg = p.muted
	default:
		if call("IsWindowEnabled", control) == 0 {
			fg, bg = p.disabledInk, p.disabled
		}
	}
	setTextColor.Call(dc, uintptr(fg))
	setBackgroundColor.Call(dc, uintptr(bg))
	setBrushColor.Call(dc, uintptr(bg))
	return dcBrush
}

// DRAWITEMSTRUCT is provided by USER32 for native owner-drawn tabs and buttons.
type drawItem struct {
	kind, id, item, action, state uint32
	window, dc                    uintptr
	bounds                        rect
	data                          uintptr
}

const (
	odtButton = 4
	odtTab    = 101
)

var tabNames = [...]string{"抓包", "回放", "网关分析"}

func (a *application) drawControl(address uintptr) uintptr {
	var d drawItem
	ok, _, _ := kernel32.NewProc("ReadProcessMemory").Call(^uintptr(0), address, uintptr(unsafe.Pointer(&d)), unsafe.Sizeof(d), 0)
	if ok == 0 || (d.kind != odtButton && d.kind != odtTab) {
		return 0
	}
	// WM_DRAWITEM lends the parent's DC. Restore its complete state, including
	// text/background modes and stock brush colors, before returning it.
	saved, _, _ := gdi32.NewProc("SaveDC").Call(d.dc)
	if saved != 0 {
		defer gdi32.NewProc("RestoreDC").Call(d.dc, saved)
	}
	p := a.colors
	foreground, face, edge := p.ink, p.surface, p.line
	var label string
	if d.kind == odtTab {
		if d.item >= uint32(len(tabNames)) {
			return 0
		}
		label = tabNames[d.item]
		m := a.mode(int(d.item) + 1)
		fill(d.dc, d.bounds, p.canvas)
		d.bounds.Left += int32(a.px(2))
		d.bounds.Right -= int32(a.px(2))
		if int(d.item)+1 == a.page {
			foreground, face, edge = p.accentInk, m.solid, m.solid
		} else {
			foreground, face, edge = m.solid, m.tint, m.tint
		}
	} else {
		back := p.surface
		if d.id == idUpdate || d.id == idCancelUpdate {
			back = p.header
		}
		fill(d.dc, d.bounds, back)
		label = windowText(d.window)
		m := a.mode(a.page)
		switch int(d.id) {
		case idStart, idReplay, idGatewayStart:
			foreground, face, edge = p.accentInk, m.solid, m.solid
		case idReport, idAnalyze, idGatewayRecord:
			foreground, face, edge = m.solid, m.tint, m.tint
		case idDelete, idStop, idStopReplay, idGatewayStop, idStopReport, idCancelUpdate:
			foreground, face, edge = p.alert, p.alertTint, p.alertTint
		case idUpdate:
			foreground, face, edge = p.header, p.headerMuted, p.headerMuted
		}
		if d.state&4 != 0 {
			foreground, face, edge = p.disabledInk, p.disabled, p.disabled
		}
		if d.state&1 != 0 {
			foreground, face, edge = p.accentInk, m.solid, p.ink
		}
	}
	rounded(d.dc, d.bounds, a.px(9), face, edge)
	setTextColor.Call(d.dc, uintptr(foreground))
	gdi32.NewProc("SetBkMode").Call(d.dc, 1)
	font := a.fonts.heading
	if font == 0 {
		font = a.font
	}
	old, _, _ := selectObject.Call(d.dc, font)
	drawText.Call(d.dc, uintptr(unsafe.Pointer(wide(label))), ^uintptr(0), uintptr(unsafe.Pointer(&d.bounds)), 0x825) // Center, vertically centered, single-line, no prefix.
	selectObject.Call(d.dc, old)
	if d.state&0x10 != 0 && d.state&0x200 == 0 {
		inset := int32(max(2, a.px(3)))
		r := rect{d.bounds.Left + inset, d.bounds.Top + inset, d.bounds.Right - inset, d.bounds.Bottom - inset}
		call("DrawFocusRect", d.dc, uintptr(unsafe.Pointer(&r)))
	}
	return 1
}

func (a *application) styleList(handle uintptr) {
	send(handle, lvmFirst+1, 0, uintptr(a.colors.surface))
	send(handle, lvmFirst+36, 0, uintptr(a.colors.ink))
	send(handle, lvmFirst+38, 0, uintptr(a.colors.surface))
}

// The fixed native layout uses client dimensions. Reserve the actual non-client
// border and title bar before fitting either dimension to the monitor work area.
func (a *application) windowSize(style uintptr, work rect) (int, int) {
	var frame rect
	call("AdjustWindowRectEx", uintptr(unsafe.Pointer(&frame)), style, 0, 0)
	fw, fh := int(frame.Right-frame.Left), int(frame.Bottom-frame.Top)
	if work.Right > work.Left && work.Bottom > work.Top {
		a.scale = min(a.scale, float64(int(work.Right-work.Left)-fw)/960, float64(int(work.Bottom-work.Top)-fh)/764)
	}
	return a.px(960) + fw, a.px(764) + fh
}
