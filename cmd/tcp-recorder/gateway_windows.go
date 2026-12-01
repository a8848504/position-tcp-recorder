package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"positioning/tcp-recorder/internal/capture"
	"positioning/tcp-recorder/internal/gateway"
	"positioning/tcp-recorder/internal/recording"
)

func (a *application) makeGatewayUI() {
	g := func(class, label string, style uint32, id, x, y, w, h int) uintptr {
		return a.pageControl(pageGateway, class, label, style, id, x, y, w, h)
	}
	g("STATIC", "网关采样", 0, idGatewayHeading, 36, 133, 220, 23)
	g("STATIC", "接收端口", 0, 240, 36, 164, 70, 22)
	g("EDIT", "7115", 0x00810080, idGatewayPort, 110, 160, 76, 28)
	g("STATIC", "采样秒数", 0, 241, 200, 164, 72, 22)
	g("EDIT", "60", 0x00810080, idGatewaySeconds, 276, 160, 58, 28)
	mode := g("COMBOBOX", "", 0x00210003, idGatewayMode, 350, 160, 230, 160)
	for _, name := range []string{"系统免安装采样", "实时统计（已有 Npcap）"} {
		send(mode, 0x0143, 0, uintptr(unsafe.Pointer(wide(name))))
	}
	send(mode, 0x014E, 0, 0)
	g("BUTTON", "开始采样", 0x00010000, idGatewayStart, 624, 155, 146, 34)
	g("BUTTON", "结束采样", 0x00010000, idGatewayStop, 780, 155, 144, 34)
	g("STATIC", "尚未选择录制", 0, 242, 36, 201, 560, 45)
	g("BUTTON", "选择录制", 0x00010000, idGatewayChoose, 624, 201, 120, 32)
	g("BUTTON", "分析所选录制", 0x00010000, idGatewayRecord, 754, 201, 170, 32)
	g("STATIC", "网关列表", 0, idGatewayListHeading, 36, 273, 100, 23)
	g("STATIC", "现场采样或选择已有录制后分析。", 0, 243, 148, 273, 776, 40)
	a.gatewayList = g("SysListView32", "", 0x0081000D, idGatewayList, 36, 313, 888, 166)
	send(a.gatewayList, lvmFirst+54, 0, 0x00010020)
	a.styleList(a.gatewayList)
	columns := []struct {
		name  string
		width int
	}{{"网关 MAC / ID", 178}, {"上报地址", 136}, {"SIM 原始值", 98}, {"类型", 82}, {"模组 1", 76}, {"模组 2", 76}, {"差异", 68}, {"结论", 62}, {"首帧", 64}}
	for i, col := range columns {
		item := listColumn{Mask: 7, Width: int32(a.px(col.width)), Text: wide(col.name), SubItem: int32(i)}
		send(a.gatewayList, lvmFirst+97, uintptr(i), uintptr(unsafe.Pointer(&item)))
	}
	g("STATIC", "通道明细", 0, idChannelsHeading, 36, 507, 140, 23)
	g("STATIC", "选中网关后显示 16 个通道的数量。", 0, 244, 36, 532, 888, 64)
	g("STATIC", "通道 = 卡 MAC 末字节 % 16；0–7 为模组 1，8–15 为模组 2。差异超过较大值的 40% 标红。\r\n统计有效卡上报次数；去重卡数单独显示。点击“首帧 / 查看”可复制完整原始报文。", 0, 245, 36, 598, 888, 40)
}

func (a *application) gatewaySelectionLabel() {
	label := "未选择录制；点击“选择录制”到列表选择。"
	if r := a.selected(); r != nil {
		label = fmt.Sprintf("所选：%s · TCP %d", r.Started.Format("01-02 15:04:05"), r.Port)
		if r.Note != "" {
			label += " · " + r.Note
		}
	}
	text(a.controls[242], label)
}

func (a *application) updateGatewayButtons(idle bool, selected *recording.Recording) {
	enabled(a.controls[idGatewayStart], idle)
	enabled(a.controls[idGatewayRecord], idle && selected != nil && capture.CanPrepare(*selected))
	enabled(a.controls[idGatewayChoose], a.busy == "")
	collecting := a.busy == "gateway-sampling" || a.busy == "gateway-live"
	enabled(a.controls[idGatewayStop], (collecting || a.busy == "gateway-processing") && !a.gatewayStopRequested)
	if a.busy == "gateway-processing" {
		text(a.controls[idGatewayStop], "取消分析")
	} else {
		text(a.controls[idGatewayStop], "结束采样")
	}
	for _, id := range []int{idGatewayPort, idGatewaySeconds, idGatewayMode} {
		enabled(a.controls[id], a.busy == "")
	}
}

func (a *application) resetGatewayResult(source string) {
	a.showGatewaySample(&gateway.Sample{Report: &gateway.Report{}})
	text(a.controls[243], source)
}

func (a *application) gatewayProgress(value string) {
	a.post(func() { text(a.status, value) })
}

func (a *application) startGatewaySample() {
	port, err := strconv.Atoi(strings.TrimSpace(windowText(a.controls[idGatewayPort])))
	if err != nil || recording.ValidatePort(port) != nil {
		a.failure(fmt.Errorf("请输入 1 到 65535 之间的网关接收端口"))
		return
	}
	seconds, err := strconv.Atoi(strings.TrimSpace(windowText(a.controls[idGatewaySeconds])))
	if err != nil || seconds < 5 || seconds > 1800 {
		a.failure(fmt.Errorf("采样时长请输入 5 到 1800 秒"))
		return
	}
	duration := time.Duration(seconds) * time.Second
	a.gatewayStop = make(chan struct{})
	a.gatewayStopRequested = false
	a.resetGatewayResult(fmt.Sprintf("现场采样 · TCP %d · %d 秒", port, seconds))
	if send(a.controls[idGatewayMode], 0x0147, 0, 0) == 1 {
		a.begin("gateway-live", "正在打开 Npcap 网卡…")
		stop := a.gatewayStop
		go func() {
			sample, err := gateway.RunLive(uint16(port), duration, stop, a.gatewayProgress, func(s *gateway.Sample) {
				a.post(func() { a.showGatewaySample(s); text(a.status, gateway.Status(s)) })
			})
			a.post(func() { a.finishGateway(sample, err) })
		}()
		return
	}
	a.begin("gateway-sampling", "正在检查 Windows 系统采集能力…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		engine := capture.SystemEngine(ctx)
		a.post(func() {
			if a.exitRequested || a.gatewayStopRequested {
				a.finishGateway(nil, context.Canceled)
				return
			}
			if engine == "netsh" && dialog(a.window, "系统兼容采样", "当前 Windows 使用兼容模式，会保存本机 TCP 原始日志，采样结束后筛选所选端口做网关分析。原始录制保留在列表中，可手动删除。\r\n\r\n是否开始？", 0x00000024) != 6 {
				a.finishGateway(nil, context.Canceled)
				return
			}
			a.launchGatewaySystem(port, duration, engine)
		})
	}()
}

// System sampling deliberately reuses the recorder's owned capture session.
// Stop saves raw data first. Only this explicitly requested gateway operation
// then converts and analyzes it; the ordinary save path remains unchanged.
func (a *application) launchGatewaySystem(port int, duration time.Duration, engine string) {
	stop := a.gatewayStop
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	go func() {
		defer cancel()
		startCtx, startCancel := context.WithTimeout(context.Background(), 30*time.Second)
		h, err := capture.Start(startCtx, capture.Config{Engine: engine, Root: a.root, Tools: a.tools, Port: port, Note: "网关分析现场采样", Log: a.log})
		startCancel()
		if err != nil {
			a.post(func() { a.finishGateway(nil, err) })
			return
		}
		start := time.Now()
		timer := time.NewTimer(duration)
		ticks := time.NewTicker(time.Second)
	collect:
		for {
			select {
			case <-stop:
				break collect
			case <-ctx.Done():
				break collect
			case <-timer.C:
				break collect
			case <-ticks.C:
				s := h.PollLive(time.Now())
				a.gatewayProgress(fmt.Sprintf("网关采样 TCP %d · 剩余 %d 秒 · 接收估算 %s · 原始文件 %s · %s", port, max(0, int((duration-time.Since(start)).Seconds()+0.99)), sizeLabel(int64(min(s.ReceivedBytes, uint64(1<<63-1)))), sizeLabel(s.FileBytes), s.State(time.Now())))
			}
		}
		timer.Stop()
		ticks.Stop()
		elapsed := time.Since(start)
		a.gatewayProgress("正在停止网关采样并保存原始录制…")
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 30*time.Minute)
		err = h.Stop(stopCtx)
		stopCancel()
		if err != nil && h.Active() {
			// Retain ownership and the retry-stop button if Windows could not
			// stop. Never silently abandon a live native trace session.
			a.post(func() {
				a.gatewayStop = nil
				a.gatewayStopRequested = false
				a.cancel = nil
				a.exitRequested = false
				a.handle = h
				a.liveID = h.Recording.ID
				a.liveStats = capture.LiveStats{}
				a.captureStopRequested = false
				a.begin("capture", "网关采样未停止，请点击“结束抓包并保存”重试。")
				a.selectPage(pageCapture)
				a.refresh()
				a.selectRecording(h.Recording.ID)
				a.startLive(h)
				a.failure(err)
			})
			return
		}
		if err != nil {
			a.post(func() { a.finishGateway(nil, err) })
			return
		}
		r := *h.Recording
		a.post(func() {
			a.gatewayStopRequested = false
			a.begin("gateway-processing", "采样已保存，正在转换所选采样并分析网关…")
		})
		var sample *gateway.Sample
		if err = capture.EnsureCapture(ctx, a.tools, &r, a.gatewayProgress); err == nil {
			sample, err = readGatewayRecording(ctx, r, a.gatewayProgress)
			if sample != nil {
				sample.Duration = elapsed
			}
		}
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		a.post(func() {
			a.finishGateway(sample, err)
			if !a.exitRequested {
				a.selectRecording(r.ID)
			}
		})
	}()
}

func (a *application) stopGateway() {
	switch a.busy {
	case "gateway-sampling", "gateway-live":
		if a.gatewayStop != nil && !a.gatewayStopRequested {
			a.gatewayStopRequested = true
			close(a.gatewayStop)
			text(a.status, "正在结束采样，保留已收集数据…")
		}
	case "gateway-processing":
		if a.cancel != nil {
			a.gatewayStopRequested = true
			a.cancel()
			text(a.status, "正在取消网关分析，原始录制保留…")
		}
	}
	a.updateButtons()
}

func (a *application) analyzeGatewayRecording() {
	selected := a.selected()
	if selected == nil {
		return
	}
	r := *selected
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	a.gatewayStopRequested = false
	a.resetGatewayResult(fmt.Sprintf("录制 %s · TCP %d · %s", r.Started.Format("2006-01-02 15:04:05"), r.Port, r.Note))
	a.begin("gateway-processing", "正在准备所选录制的网关分析…")
	go func() {
		defer cancel()
		err := capture.EnsureCapture(ctx, a.tools, &r, a.gatewayProgress)
		var sample *gateway.Sample
		if err == nil {
			sample, err = readGatewayRecording(ctx, r, a.gatewayProgress)
			if sample != nil && r.DurationNS > 0 {
				sample.Duration = time.Duration(r.DurationNS)
			}
		}
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		a.post(func() { a.finishGateway(sample, err) })
	}()
}

func readGatewayRecording(ctx context.Context, r recording.Recording, progress func(string)) (*gateway.Sample, error) {
	if recording.ValidatePort(r.Port) != nil {
		return nil, fmt.Errorf("录制接收端口无效")
	}
	paths := make([]string, 0, len(r.CaptureFiles))
	for _, name := range r.CaptureFiles {
		if filepath.Base(name) != name || strings.ContainsAny(name, `\/`) {
			return nil, fmt.Errorf("抓包文件名无效")
		}
		paths = append(paths, filepath.Join(r.Directory, name))
	}
	local := make(map[netip.Addr]bool)
	for _, value := range r.LocalAddresses {
		if addr, err := netip.ParseAddr(value); err == nil {
			local[addr.Unmap()] = true
		}
	}
	return gateway.ReadFiles(ctx, paths, uint16(r.Port), local, progress)
}

func (a *application) finishGateway(sample *gateway.Sample, err error) {
	a.gatewayStop = nil
	a.gatewayStopRequested = false
	if errors.Is(err, context.Canceled) {
		a.finished("网关分析已取消，已有原始录制保留。")
		return
	}
	if err != nil {
		a.finished("网关分析未完成，原始数据保留。")
		if !a.exitRequested {
			a.failure(err)
		}
		return
	}
	if sample == nil {
		a.finished("网关分析未返回结果")
		return
	}
	a.showGatewaySample(sample)
	status := gateway.Status(sample)
	a.appendLog(status)
	a.finished(status)
}
