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
		if w.page != 0 {
			show := uintptr(0)
			if w.page == page || (w.page == pageLibrary && page != pageGateway) {
				show = 5
			}
			call("ShowWindow", w.handle, show)
		}
	}
	a.updateButtons()
	a.gatewaySelectionLabel()
}

func (a *application) makeUI() {
	a.control("STATIC", "定位系统 TCP 录制与回放", 0, 201, 22, 16, 420, 30)
	a.control("STATIC", "按模块操作：抓包负责保存，分析与回放由所选记录手动执行。", 0, 202, 22, 53, 640, 24)
	a.makeUpdateUI()
	tabs := a.control("SysTabControl32", "", 0x04010000, idTabs, 22, 86, 914, 36)
	for i, name := range []string{"抓包", "回放", "网关分析"} {
		item := tabItem{Mask: 1, Text: wide(name)}
		send(tabs, 0x133E, uintptr(i), uintptr(unsafe.Pointer(&item)))
	}
	c := func(class, label string, style uint32, id, x, y, w, h int) uintptr {
		return a.pageControl(pageCapture, class, label, style, id, x, y, w, h)
	}
	p := func(class, label string, style uint32, id, x, y, w, h int) uintptr {
		return a.pageControl(pageReplay, class, label, style, id, x, y, w, h)
	}
	c("STATIC", "接收端口", 0, 203, 34, 137, 74, 24)
	c("EDIT", "9000", 0x00810080, idCapturePort, 112, 132, 86, 30)
	engine := c("COMBOBOX", "", 0x00210003, idEngine, 214, 132, 252, 180)
	for _, name := range []string{"系统免安装（推荐）", "Wireshark（已有 Npcap）"} {
		send(engine, 0x0143, 0, uintptr(unsafe.Pointer(wide(name))))
	}
	send(engine, 0x014E, 0, 0)
	c("BUTTON", "开始抓包", 0x00010000, idStart, 490, 130, 142, 34)
	c("BUTTON", "结束抓包并保存", 0x00010000, idStop, 648, 130, 202, 34)
	c("STATIC", "本次备注", 0, 211, 34, 180, 74, 24)
	note := c("EDIT", "", 0x00810080, idCaptureNote, 112, 174, 798, 30)
	send(note, 0x00C5, 1000, 0)
	c("BUTTON", "滚动抓包", 0x00010003, idRolling, 34, 216, 120, 28)
	c("STATIC", "每", 0, 216, 174, 220, 24, 24)
	minutes := c("EDIT", "1", 0x00810080, idRollMinutes, 204, 214, 78, 30)
	send(minutes, 0x00C5, 5, 0)
	c("STATIC", "分钟保存一段，继续抓取；保留全部历史段。", 0, 217, 294, 220, 594, 24)
	p("STATIC", "目标 IP", 0, 206, 34, 138, 72, 24)
	p("EDIT", "127.0.0.1", 0x00810080, idHost, 112, 132, 264, 32)
	p("STATIC", "端口", 0, 207, 396, 138, 42, 24)
	p("EDIT", "9000", 0x00810080, idTargetPort, 446, 132, 106, 32)
	p("STATIC", "倍速", 0, 208, 576, 138, 42, 24)
	speed := p("COMBOBOX", "", 0x00210003, idSpeed, 626, 132, 106, 150)
	for _, name := range []string{"0.5", "1", "2", "5"} {
		send(speed, 0x0143, 0, uintptr(unsafe.Pointer(wide(name))))
	}
	send(speed, 0x014E, 1, 0)
	p("BUTTON", "整理所选回放", 0x00010000, idAnalyze, 34, 180, 190, 36)
	p("BUTTON", "开始回放", 0x00010000, idReplay, 242, 180, 146, 36)
	p("BUTTON", "暂停", 0x00010000, idPauseReplay, 406, 180, 128, 36)
	p("BUTTON", "停止回放", 0x00010000, idStopReplay, 552, 180, 146, 36)
	p("STATIC", "选择下方记录，先整理回放文件，再开始回放。支持暂停、继续及断线自动重连。", 0, 218, 34, 230, 878, 26)
	l := func(class, label string, style uint32, id, x, y, w, h int) uintptr {
		return a.pageControl(pageLibrary, class, label, style, id, x, y, w, h)
	}
	l("STATIC", "录制列表", 0, 204, 34, 264, 182, 24)
	l("BUTTON", "刷新", 0x00010000, idRefresh, 532, 254, 90, 28)
	l("BUTTON", "打开目录", 0x00010000, idFolder, 634, 254, 130, 28)
	l("BUTTON", "删除录制", 0x00010000, idDelete, 776, 254, 134, 28)
	a.list = l("SysListView32", "", 0x0081000D, idList, 34, 292, 876, 164)
	send(a.list, lvmFirst+54, 0, 0x00000020|0x00000001|0x00010000|0x00004000)
	columns := []struct {
		name  string
		width int
	}{{"录制时间 / 分段", 208}, {"端口", 52}, {"时长", 70}, {"数据量", 150}, {"连接数", 64}, {"状态", 164}, {"备注", 240}}
	for i, c := range columns {
		column := listColumn{Mask: 7, Width: int32(a.px(c.width)), Text: wide(c.name), SubItem: int32(i)}
		send(a.list, lvmFirst+97, uintptr(i), uintptr(unsafe.Pointer(&column)))
	}
	a.details = l("STATIC", "选择记录后，点击“分析报告”或切换到“回放”。", 0, 205, 34, 466, 876, 40)
	l("STATIC", "所选备注", 0, 212, 34, 520, 74, 24)
	selected := l("EDIT", "", 0x00810080, idSelectedNote, 112, 514, 624, 30)
	send(selected, 0x00C5, 1000, 0)
	l("BUTTON", "保存备注", 0x00010000, idSaveNote, 752, 512, 158, 34)
	c("STATIC", "上报周期(秒)", 0, 213, 34, 570, 108, 24)
	c("EDIT", "2", 0x00810080, idInterval, 146, 564, 68, 30)
	c("STATIC", "设备 MAC", 0, 214, 234, 570, 78, 24)
	macs := c("EDIT", "", 0x00810080, idMACs, 318, 564, 592, 30)
	send(macs, 0x00C5, 4096, 0)
	c("STATIC", "多个 MAC 用逗号或空格分隔，留空分析全部。", 0, 215, 34, 610, 464, 24)
	c("BUTTON", "分析报告", 0x00010000, idReport, 534, 604, 192, 32)
	c("BUTTON", "停止分析", 0x00010000, idStopReport, 744, 604, 166, 32)
	p("STATIC", "保存时不运行转换或分析。整理只生成所选记录的回放文件；HTML 报告在“抓包”页手动生成。", 0, 219, 34, 570, 876, 54)
	a.makeGatewayUI()
	a.status = a.control("STATIC", "正在准备内置组件…", 0, 209, 22, 658, 914, 44)
	a.logBox = a.control("EDIT", "", 0x00A108C4, 210, 22, 708, 914, 50)
	a.selectPage(pageCapture)
}
