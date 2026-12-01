package capture

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"positioning/tcp-recorder/internal/recording"
)

// EnsureCapture is deliberately separate from Stop/Roll. It converts and
// merges just the selected record, without generating a report or events.tcr.
func EnsureCapture(ctx context.Context, tools string, r *recording.Recording, log func(string)) error {
	return ensureCaptureUsing(ctx, tools, r, log, run)
}
func ensureCaptureUsing(ctx context.Context, tools string, r *recording.Recording, log func(string), execute executor) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(r.CaptureFiles) == 1 {
		name := r.CaptureFiles[0]
		if filepath.Base(name) != name || strings.ContainsAny(name, `\/`) {
			return fmt.Errorf("抓包文件名无效")
		}
		if err := validPCAPNG(filepath.Join(r.Directory, name)); err == nil {
			return nil
		}
	}
	if r.Engine == "netsh" {
		return prepareNetsh(ctx, tools, r, execute, nil, log)
	}
	var files []string
	for _, name := range r.RawFiles {
		if filepath.Base(name) != name || strings.ContainsAny(name, `\/`) {
			return fmt.Errorf("原始抓包文件名无效")
		}
		files = append(files, filepath.Join(r.Directory, name))
	}
	if len(files) == 0 {
		var err error
		pattern := "*.pcapng"
		if r.Engine == "pktmon" {
			pattern = "*.etl"
		}
		files, err = filepath.Glob(filepath.Join(r.Directory, pattern))
		if err != nil {
			return err
		}
	}
	if len(files) == 0 {
		return fmt.Errorf("所选记录没有可转换的原始文件")
	}
	work, err := os.MkdirTemp(r.Directory, ".capture-prepare-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	pcaps := files
	if r.Engine == "pktmon" {
		pcaps = nil
		for i, path := range files {
			out := filepath.Join(work, fmt.Sprintf("part-%06d.pcapng", i))
			if log != nil {
				log(fmt.Sprintf("正在转换所选记录 %d/%d…", i+1, len(files)))
			}
			if _, err := execute(ctx, systemTool("pktmon.exe"), "etl2pcap", path, "--out", out); err != nil {
				if _, fallback := execute(ctx, systemTool("pktmon.exe"), "pcapng", path, "--out", out); fallback != nil {
					return fmt.Errorf("导出所选系统抓包: %w", err)
				}
			}
			if err := validPCAPNG(out); err != nil {
				return err
			}
			pcaps = append(pcaps, out)
		}
	}
	merged := filepath.Join(work, "traffic.pcapng")
	if log != nil {
		log("正在合并所选记录的抓包文件…")
	}
	args := append([]string{"-w", merged}, pcaps...)
	if _, err := execute(ctx, filepath.Join(tools, "mergecap.exe"), args...); err != nil {
		return err
	}
	if err := validPCAPNG(merged); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	target := filepath.Join(r.Directory, "traffic.pcapng")
	if err := os.Rename(merged, target); err != nil {
		return err
	}
	r.CaptureFiles = []string{"traffic.pcapng"}
	if r.Status != "ready" {
		r.Status = "saved"
	}
	r.Error = ""
	return r.Save()
}
