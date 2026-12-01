package gateway

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"
)

type Sample struct {
	Report   *Report
	Duration time.Duration
	Warning  string
}

// ReadFiles keeps one TCP session across files, and never loads a capture in
// memory as a whole. Callers pass files in capture order.
func ReadFiles(ctx context.Context, paths []string, port uint16, local map[netip.Addr]bool, progress func(string)) (*Sample, error) {
	if port == 0 {
		return nil, fmt.Errorf("网关接收端口必须在 1 到 65535 之间")
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("没有选择抓包文件")
	}
	session := NewSession(port, local)
	for i, path := range paths {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		info, err := file.Stat()
		if err != nil {
			file.Close()
			return nil, err
		}
		reader := &progressReader{Reader: file, size: info.Size(), index: i + 1, total: len(paths), progress: progress}
		err = session.ReadCapture(ctx, reader)
		closeErr := file.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
	}
	report := session.Finish(0)
	duration := report.LastTCPPayload.Sub(report.FirstTCPPayload)
	return &Sample{Report: report, Duration: max(0, duration)}, nil
}

type progressReader struct {
	io.Reader
	size, read   int64
	index, total int
	last         time.Time
	progress     func(string)
}

func (r *progressReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.read += int64(n)
	if r.progress != nil && time.Since(r.last) >= time.Second {
		r.last = time.Now()
		r.progress(fmt.Sprintf("正在分析网关文件 %d/%d · %.1f / %.1f MiB", r.index, r.total, float64(r.read)/(1<<20), float64(r.size)/(1<<20)))
	}
	return n, err
}

func Status(sample *Sample) string {
	report := sample.Report
	status := fmt.Sprintf("采样 %.0f 秒 · 目标端口 TCP 包 %d · 网关 %d", sample.Duration.Seconds(), report.TCPPackets, len(report.Gateways))
	if !report.FirstTCPPayload.IsZero() {
		status += fmt.Sprintf(" · 载荷跨度 %.0f 秒", report.LastTCPPayload.Sub(report.FirstTCPPayload).Seconds())
	}
	if len(report.Gateways) == 0 {
		status += " · 未识别到网关"
	}
	var issues []string
	if sample.Warning != "" {
		issues = append(issues, sample.Warning)
	}
	for _, issue := range []struct {
		label string
		count uint64
	}{
		{"TCP 缺口", report.TCPGaps}, {"缺失字节", report.MissingTCPBytes}, {"抓包丢失", report.CaptureDropped},
		{"截断", report.CaptureTruncated}, {"加密上报未统计", report.EncryptedOuterFrames},
		{"无法解析的网络包", report.UnsupportedPackets}, {"残缺外帧", report.PartialOuterFrames}, {"帧外字节", report.UnframedBytes},
	} {
		if issue.count != 0 {
			issues = append(issues, fmt.Sprintf("%s %d", issue.label, issue.count))
		}
	}
	if report.BadOuterFrames != 0 {
		issues = append(issues, fmt.Sprintf("外帧错误 %d（帧尾 %d，校验和 %d）", report.BadOuterFrames, report.BadOuterTail, report.BadOuterChecksum))
	}
	var unknown, bad uint64
	for _, g := range report.Gateways {
		unknown += g.UnknownBytes
		bad += g.BadInnerFrames
	}
	if unknown != 0 || bad != 0 {
		issues = append(issues, fmt.Sprintf("未计入内帧 %d，未识别载荷 %d 字节", bad, unknown))
	}
	if len(issues) > 0 {
		status += "\r\n可能不完整 · " + strings.Join(issues, " · ")
	}
	return status
}
