package main

import (
	"fmt"
	"strconv"
	"strings"
	"unsafe"

	"positioning/tcp-recorder/internal/gateway"
)

const (
	conclusionColumn          = 7
	rawFrameColumn            = 8
	normalConclusion          = "正常"
	abnormalConclusion        = "异常"
	normalColor        uint32 = 0x00346516
	abnormalColor      uint32 = 0x001823b4
)

type gatewayCells [rawFrameColumn + 1]string
type gatewayRow struct {
	cells      gatewayCells
	firstFrame string
}

type listCustomDraw struct {
	header                     notifyHeader
	stage                      uint32
	deviceContext              uintptr
	bounds                     [4]int32
	item                       uintptr
	itemState                  uint32
	itemParam                  uintptr
	textColor, backgroundColor uint32
	subItem                    int32
}

type listClick struct {
	header                      notifyHeader
	item, subItem               int32
	newState, oldState, changed uint32
	position                    [2]int32
}

type listHit struct {
	position             [2]int32
	flags                uint32
	item, subItem, group int32
}

func moduleConclusion(first, second uint64) string {
	larger, smaller := max(first, second), min(first, second)
	// Exact 2/5 threshold without float rounding or uint64 overflow.
	limit := (larger/5)*2 + ((larger%5)*2)/5
	if larger-smaller > limit {
		return abnormalConclusion
	}
	return normalConclusion
}

func gatewayCellsFor(g *gateway.Gateway) gatewayRow {
	label := g.MAC
	if label == "" {
		label = g.ID
	}
	types := make([]string, len(g.DeviceTypes))
	for i, kind := range g.DeviceTypes {
		types[i] = fmt.Sprintf("0x%02X", kind)
	}
	first, second := g.Modules[0], g.Modules[1]
	difference := 0.0
	if largest := max(first, second); largest > 0 {
		difference = float64(largest-min(first, second)) * 100 / float64(largest)
	}
	row := gatewayRow{cells: gatewayCells{label, g.Address, g.SIMHex, strings.Join(types, ", "),
		strconv.FormatUint(first, 10), strconv.FormatUint(second, 10), fmt.Sprintf("%.1f%%", difference), moduleConclusion(first, second)}, firstFrame: g.FirstFrame}
	if row.firstFrame != "" {
		row.cells[rawFrameColumn] = "查看"
	}
	return row
}

func (a *application) showGatewaySample(sample *gateway.Sample) {
	selectedKey := ""
	selected := int(int32(send(a.gatewayList, lvmFirst+12, ^uintptr(0), 2)))
	if selected >= 0 && selected < len(a.gatewayRows) {
		selectedKey = a.gatewayRows[selected].cells[0]
	}
	a.gatewaySample = sample
	gateways := sample.Report.Gateways
	for index, g := range gateways {
		row := gatewayCellsFor(g)
		var previous gatewayCells
		if index == len(a.gatewayRows) {
			a.gatewayRows = append(a.gatewayRows, row)
			item := listItem{Mask: 1, Item: int32(index), Text: wide(row.cells[0])}
			if result := send(a.gatewayList, lvmFirst+77, 0, uintptr(unsafe.Pointer(&item))); int32(result) < 0 {
				a.gatewayRows = a.gatewayRows[:index]
				text(a.status, "无法添加网关列表行")
				return
			}
			previous[0] = row.cells[0]
		} else {
			previous = a.gatewayRows[index].cells
			a.gatewayRows[index] = row
		}
		for col, value := range row.cells {
			if previous[col] != value {
				item := listItem{SubItem: int32(col), Text: wide(value)}
				send(a.gatewayList, lvmFirst+116, uintptr(index), uintptr(unsafe.Pointer(&item)))
			}
		}
	}
	for i := len(a.gatewayRows) - 1; i >= len(gateways); i-- {
		send(a.gatewayList, lvmFirst+8, uintptr(i), 0)
	}
	clear(a.gatewayRows[len(gateways):])
	a.gatewayRows = a.gatewayRows[:len(gateways)]
	index := 0
	for i, row := range a.gatewayRows {
		if row.cells[0] == selectedKey {
			index = i
			break
		}
	}
	if len(gateways) > 0 {
		item := listItem{State: 2, StateMask: 2}
		send(a.gatewayList, lvmFirst+43, uintptr(index), uintptr(unsafe.Pointer(&item)))
	}
	a.gatewayDetails()
}

func (a *application) gatewayDetails() {
	index := int(int32(send(a.gatewayList, lvmFirst+12, ^uintptr(0), 2)))
	if a.gatewaySample == nil || index < 0 || index >= len(a.gatewaySample.Report.Gateways) {
		text(a.controls[244], "选中网关后显示 16 个通道的数量。")
		return
	}
	g := a.gatewaySample.Report.Gateways[index]
	lines := []string{fmt.Sprintf("去重卡数 %d · 无效内帧 %d · 未识别载荷 %d 字节 · 原始 ID %s", g.UniqueCards, g.BadInnerFrames, g.UnknownBytes, g.ID)}
	for module := 0; module < 2; module++ {
		channels := make([]string, 8)
		for i := 0; i < 8; i++ {
			n := module*8 + i
			channels[i] = fmt.Sprintf("%d: %d", n, g.Channels[n])
		}
		lines = append(lines, fmt.Sprintf("模组 %d  通道  %s", module+1, strings.Join(channels, "    ")))
	}
	text(a.controls[244], strings.Join(lines, "\r\n"))
}

func (a *application) drawGatewayList(draw *listCustomDraw) uintptr {
	if a.colors.highContrast {
		return 0
	} // Leave system contrast colors to the list view.
	switch draw.stage {
	case 1, 0x10001:
		return 0x20
	case 0x30001:
		if draw.subItem == conclusionColumn && draw.item < uintptr(len(a.gatewayRows)) {
			draw.textColor = normalColor
			if a.gatewayRows[draw.item].cells[conclusionColumn] == abnormalConclusion {
				draw.textColor = abnormalColor
			}
			return 2
		}
	}
	return 0
}

func (a *application) clickGatewayList(click *listClick) {
	hit := listHit{position: click.position}
	row := send(a.gatewayList, lvmFirst+57, 0, uintptr(unsafe.Pointer(&hit)))
	if row < uintptr(len(a.gatewayRows)) && hit.subItem == rawFrameColumn && a.gatewayRows[row].firstFrame != "" {
		selected := a.gatewayRows[row]
		a.post(func() { a.showRawFrame(selected) })
	}
}

func (a *application) gatewayNotify(header notifyHeader, address uintptr) uintptr {
	switch header.Code {
	case ^uint32(11): // NM_CUSTOMDRAW.
		var draw listCustomDraw
		if ok, _, _ := kernel32.NewProc("ReadProcessMemory").Call(^uintptr(0), address, uintptr(unsafe.Pointer(&draw)), unsafe.Sizeof(draw), 0); ok != 0 {
			result := a.drawGatewayList(&draw)
			if result == 2 {
				kernel32.NewProc("WriteProcessMemory").Call(^uintptr(0), address+unsafe.Offsetof(draw.textColor), uintptr(unsafe.Pointer(&draw.textColor)), unsafe.Sizeof(draw.textColor), 0)
			}
			return result
		}
	case ^uint32(1): // NM_CLICK.
		var click listClick
		if ok, _, _ := kernel32.NewProc("ReadProcessMemory").Call(^uintptr(0), address, uintptr(unsafe.Pointer(&click)), unsafe.Sizeof(click), 0); ok != 0 {
			a.clickGatewayList(&click)
		}
	case 0xffffff9b: // LVN_ITEMCHANGED.
		a.gatewayDetails()
	}
	return 0
}
