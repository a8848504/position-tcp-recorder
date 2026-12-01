package capture

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"positioning/tcp-recorder/internal/recording"
)

func (h *Handle) rawFiles() ([]string, error) {
	directory := h.rawDirectory
	if directory == "" {
		directory = h.Recording.Directory
	}
	extension := "*.etl"
	if h.config.Engine == "dumpcap" {
		extension = "capture*.pcapng"
	}
	files, err := filepath.Glob(filepath.Join(directory, extension))
	if err != nil {
		return nil, err
	}
	var pending []string
	for _, name := range files {
		if !h.published[name] {
			pending = append(pending, name)
		}
	}
	sort.Strings(pending)
	return pending, nil
}

// Move only closed capture files, then save a manifest. No converter, tshark,
// mergecap or protocol parser is called by saving or rolling a capture.
func (h *Handle) saveFiles(files []string, stopped time.Time) error {
	r := h.Recording
	if len(files) == 0 {
		return fmt.Errorf("没有生成原始抓包文件；请保留启动/停止日志排查")
	}
	var names []string
	var size int64
	for _, source := range files {
		target := filepath.Join(r.Directory, filepath.Base(source))
		if !strings.EqualFold(filepath.Clean(source), filepath.Clean(target)) {
			if _, err := os.Stat(target); !os.IsNotExist(err) {
				return fmt.Errorf("分段文件已存在，未覆盖：%s", target)
			}
			if err := os.Rename(source, target); err != nil {
				return fmt.Errorf("保存分段文件，原文件保留在 %s：%w", source, err)
			}
		}
		info, err := os.Stat(target)
		if err != nil {
			return err
		}
		size += info.Size()
		names = append(names, filepath.Base(target))
		if h.published != nil {
			h.published[source] = true
		}
	}
	r.RawFiles = names
	r.RawBytes = size
	r.Stopped = stopped
	r.DurationNS = stopped.Sub(r.Started).Nanoseconds()
	r.Status = "saved"
	r.Error = ""
	return r.Save()
}

func (h *Handle) saveRaw() error {
	files, err := h.rawFiles()
	if err != nil {
		return err
	}
	return h.saveFiles(files, time.Now())
}

// Roll transfers ownership of the same running capture to a new list record.
// If finalizing the old record fails after switching, next is still returned
// so the UI can retain control of the running collector and stop it safely.
func (h *Handle) Roll(ctx context.Context) (*Handle, error) {
	return h.rollUsing(ctx, rotateSystemTrace)
}

func (h *Handle) rollUsing(ctx context.Context, switchFile func(string, string) error) (*Handle, error) {
	h.stopMu.Lock()
	defer h.stopMu.Unlock()
	if !h.owned || h.config.RollInterval <= 0 {
		return nil, fmt.Errorf("当前没有启用滚动的抓包任务")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var files []string
	if h.config.Engine == "dumpcap" {
		// Native dumpcap closes the preceding file before creating its successor.
		for {
			all, err := h.rawFiles()
			if err != nil {
				return nil, err
			}
			if len(all) > 1 {
				files = all[:len(all)-1]
				break
			}
			timer := time.NewTimer(100 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
	}
	r, err := recording.New(h.config.Root, h.config.Port, h.config.Engine)
	if err != nil {
		return nil, err
	}
	r.Note = h.Recording.Note
	r.GroupID = h.Recording.GroupID
	r.Segment = h.Recording.Segment + 1
	if h.config.Engine != "dumpcap" {
		if err := switchFile(h.Recording.Directory, r.Directory); err != nil {
			r.Status = "error"
			r.Error = err.Error()
			r.Stopped = time.Now()
			_ = r.Save()
			return nil, err
		}
		files, err = h.rawFiles()
	}
	cut := time.Now()
	r.Started = cut
	r.Name = cut.Format("2006-01-02 15:04:05")
	config := h.config
	config.Note = r.Note
	directory := r.Directory
	if config.Engine == "dumpcap" {
		directory = h.rawDirectory
	}
	next := &Handle{Recording: r, config: config, cmd: h.cmd, done: h.done, filter: h.filter, owned: true, captureLog: h.captureLog, rawDirectory: directory, published: map[string]bool{}}
	// Exclude files already published in earlier segments from native dumpcap's
	// fixed output directory; previous handles keep their own immutable map.
	if err == nil {
		err = h.saveFiles(files, cut)
	}
	for name, done := range h.published {
		next.published[name] = done
	}
	h.owned = false
	h.captureLog = nil
	next.live = NewLiveMonitor(r.Directory, r.Started, newPortSource(r.Port))
	next.live.Poll(cut)
	if saveErr := r.Save(); err == nil {
		err = saveErr
	}
	return next, err
}
