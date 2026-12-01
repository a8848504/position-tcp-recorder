package main

import "unsafe"

const (
	pageCapture = 1
	pageReplay  = 2
	pageGateway = 3
	pageLibrary = -1
)

type tabItem struct {
	Mask, State, StateMask uint32
	Text                   *uint16
	TextMax, Image         int32
	Param                  uintptr
}

func (a *application) pageControl(page int, class, label string, style uint32, id, x, y, w, h int) uintptr {
	handle := a.control(class, label, style, id, x, y, w, h)
	a.widgets[len(a.widgets)-1].page = page
	return handle
}

func (a *application) selectPage(page int) {
	if page < pageCapture || page > pageGateway {
		return
	}
	a.page = page
	send(a.controls[idTabs], 0x130C, uintptr(page-1), 0)
	for _, w := range a.widgets {
		if w.page == 0 {
			continue
		}
		visible := w.page == page || (w.page == pageLibrary && page != pageGateway)
		if visible && w.page == pageLibrary {
			y, h := w.y, w.h
			if page == pageReplay {
				switch {
				case w.handle == a.list:
					h += 106
				case w.y >= 445:
					y += 106
				}
			}
			call("MoveWindow", w.handle, uintptr(a.px(w.x)), uintptr(a.px(y)), uintptr(a.px(w.w)), uintptr(a.px(h)), 0)
		}
		show := uintptr(0)
		if visible {
			show = 5
		}
		call("ShowWindow", w.handle, show)
	}
	a.updateButtons()
	a.gatewaySelectionLabel()
	call("RedrawWindow", a.window, 0, 0, 0x85) // Invalidate the panels and children for the new mode.
}

func (a *application) makeUI() {
	a.control("STATIC", "定位系统 TCP 录制与回放", 0, idTitle, 84, 9, 460, 34)
	a.control("STATIC", "端口抓包、录制回放与网关模组分析", 0, idSubtitle, 86, 47, 410, 22)
	a.makeUpdateUI()
	// Fixed-width owner-drawn native tabs preserve arrow-key navigation and selection notifications.
	tabs := a.control("SysTabControl32", "", 0x04010000|0x2000|0x0400|0x0100|0x0008, idTabs, 20, 82, 402, 37)
	size := uintptr(a.px(130)) | uintptr(a.px(32))<<16
	send(tabs, 0x1329, 0, size)
	for i, name := range tabNames {
		item := tabItem{Mask: 1, Text: wide(name)}
		send(tabs, 0x133E, uintptr(i), uintptr(unsafe.Pointer(&item)))
	}
	c := func(class, label string, style uint32, id, x, y, w, h int) uintptr {
		return a.pageControl(pageCapture, class, label, style, id, x, y, w, h)
	}
	p := func(class, label string, style uint32, id, x, y, w, h int) uintptr {
		return a.pageControl(pageReplay, class, label, style, id, x, y, w, h)
	}
	c("STATIC", "采集设置", 0, idCaptureHeading, 36, 133, 180, 23)
	c("STATIC", "接收端口", 0, 203, 36, 166, 70, 22)
	c("EDIT", "9000", 0x00810080, idCapturePort, 112, 162, 84, 27)
	engine := c("COMBOBOX", "", 0x00210003, idEngine, 210, 162, 256, 180)
	for _, name := range []string{"系统免安装（推荐）", "Wireshark（已有 Npcap）"} {
		send(engine, 0x0143, 0, uintptr(unsafe.Pointer(wide(name))))
	}
	send(engine, 0x014E, 0, 0)
	c("BUTTON", "开始抓包", 0x00010000, idStart, 624, 155, 134, 34)
	c("BUTTON", "结束抓包并保存", 0x00010000, idStop, 768, 155, 156, 34)
	c("STATIC", "本次备注", 0, 211, 36, 201, 70, 22)
	note := c("EDIT", "", 0x00810080, idCaptureNote, 112, 197, 812, 26)
	send(note, 0x00C5, 1000, 0)
	c("BUTTON", "滚动抓包", 0x00010003, idRolling, 36, 226, 110, 24)
	c("STATIC", "每", 0, 216, 158, 228, 20, 22)
	minutes := c("EDIT", "1", 0x00810080, idRollMinutes, 182, 225, 55, 25)
	send(minutes, 0x00C5, 5, 0)
	c("STATIC", "分钟保存一段，保留全部历史段。", 0, 217, 247, 229, 470, 20)
	p("STATIC", "回放目标", 0, idReplayHeading, 36, 133, 182, 23)
	p("STATIC", "目标 IP", 0, 206, 36, 164, 72, 22)
	p("EDIT", "127.0.0.1", 0x00810080, idHost, 112, 160, 240, 28)
	p("STATIC", "端口", 0, 207, 378, 164, 40, 22)
	p("EDIT", "9000", 0x00810080, idTargetPort, 424, 160, 100, 28)
	p("STATIC", "倍速", 0, 208, 548, 164, 40, 22)
	speed := p("COMBOBOX", "", 0x00210003, idSpeed, 596, 160, 100, 150)
	for _, name := range []string{"0.5", "1", "2", "5"} {
		send(speed, 0x0143, 0, uintptr(unsafe.Pointer(wide(name))))
	}
	send(speed, 0x014E, 1, 0)
	p("BUTTON", "整理所选回放", 0x00010000, idAnalyze, 36, 195, 150, 30)
	p("BUTTON", "开始回放", 0x00010000, idReplay, 196, 195, 132, 30)
	p("BUTTON", "暂停", 0x00010000, idPauseReplay, 338, 195, 108, 30)
	p("BUTTON", "停止回放", 0x00010000, idStopReplay, 456, 195, 132, 30)
	p("STATIC", "在下方选择录制，整理后可回放。支持暂停、继续及断线自动重连。", 0, 218, 36, 229, 880, 22)
	l := func(class, label string, style uint32, id, x, y, w, h int) uintptr {
		return a.pageControl(pageLibrary, class, label, style, id, x, y, w, h)
	}
	l("STATIC", "录制列表", 0, idLibraryHeading, 36, 274, 160, 24)
	l("BUTTON", "刷新", 0x00010000, idRefresh, 615, 269, 78, 29)
	l("BUTTON", "打开目录", 0x00010000, idFolder, 702, 269, 106, 29)
	l("BUTTON", "删除录制", 0x00010000, idDelete, 818, 269, 106, 29)
	a.list = l("SysListView32", "", 0x0081000D, idList, 36, 304, 888, 143)
	send(a.list, lvmFirst+54, 0, 0x00000020|0x00010000|0x00004000)
	a.styleList(a.list)
	columns := []struct {
		name  string
		width int
	}{{"录制时间 / 分段", 188}, {"端口", 58}, {"时长", 72}, {"数据量", 118}, {"连接数", 65}, {"状态", 153}, {"备注", 210}}
	for i, c := range columns {
		column := listColumn{Mask: 7, Width: int32(a.px(c.width)), Text: wide(c.name), SubItem: int32(i)}
		send(a.list, lvmFirst+97, uintptr(i), uintptr(unsafe.Pointer(&column)))
	}
	a.details = l("STATIC", "选择记录后，可生成分析报告或回放。", 0, 205, 36, 451, 888, 44)
	l("STATIC", "所选备注", 0, 212, 36, 503, 70, 23)
	selected := l("EDIT", "", 0x00810080, idSelectedNote, 112, 498, 682, 28)
	send(selected, 0x00C5, 1000, 0)
	l("BUTTON", "保存备注", 0x00010000, idSaveNote, 804, 497, 120, 30)
	c("STATIC", "离线分析报告", 0, idReportHeading, 36, 551, 150, 23)
	c("STATIC", "上报周期(秒)", 0, 213, 36, 583, 100, 22)
	c("EDIT", "2", 0x00810080, idInterval, 138, 578, 58, 28)
	c("STATIC", "设备 MAC", 0, 214, 211, 583, 78, 22)
	macs := c("EDIT", "", 0x00810080, idMACs, 292, 578, 339, 28)
	send(macs, 0x00C5, 4096, 0)
	c("STATIC", "多个 MAC 用逗号或空格分隔，留空分析全部。", 0, 215, 36, 612, 600, 23)
	c("BUTTON", "分析报告", 0x00010000, idReport, 650, 576, 134, 32)
	c("BUTTON", "停止分析", 0x00010000, idStopReport, 794, 576, 130, 32)
	a.makeGatewayUI()
	a.control("STATIC", "运行状态", 0, idStatusHeading, 36, 661, 80, 24)
	a.status = a.control("STATIC", "正在准备内置组件…", 0, idStatusText, 128, 651, 796, 44)
	a.control("STATIC", "运行日志", 0, idLogHeading, 36, 716, 80, 24)
	a.logBox = a.control("EDIT", "", 0x002108C4, idLogText, 128, 708, 796, 43)
	a.selectPage(pageCapture)
}
