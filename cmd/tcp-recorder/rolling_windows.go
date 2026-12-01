package main

import (
	"context"
	"fmt"
	"time"
)

func (a *application) rollCapture() {
	if a.handle == nil || a.busy != "capture" {
		return
	}
	h := a.handle
	if a.liveCancel != nil {
		a.liveCancel()
		a.liveCancel = nil
	}
	a.begin("rolling", "正在保存本段原始数据并切换下一段，不执行分析…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		next, err := h.Roll(ctx)
		a.post(func() {
			if next == nil {
				a.rollInterval = 0
				a.begin("capture", "滚动切换未完成，继续保存当前段；可点击结束抓包。")
				a.appendLog("滚动切换失败，原始抓包仍在运行：" + err.Error())
				a.startLive(h)
				if a.exitRequested || a.captureStopRequested {
					a.stopCapture()
				}
				return
			}
			a.handle = next
			a.liveID = next.Recording.ID
			a.begin("capture", fmt.Sprintf("第 %d 段抓包中；每 %g 分钟保存一次，不执行分析。", next.Recording.Segment, a.rollInterval.Minutes()))
			if err != nil {
				a.appendLog("上段保存提示：" + err.Error())
			} else {
				a.appendLog(fmt.Sprintf("第 %d 段已保存：%s；采集继续。", h.Recording.Segment, sizeLabel(h.Recording.RawBytes)))
			}
			a.refresh()
			if a.selected() == nil {
				a.selectRecording(next.Recording.ID)
			}
			a.startLive(next)
			if a.exitRequested || a.captureStopRequested {
				a.stopCapture()
			}
		})
	}()
}
