package capture

import (
	"fmt"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// ETW can change an active session's file without stopping its providers.
// Only a logger whose current output is in this handle's directory is touched.
type traceWnode struct {
	Size, Provider uint32
	History        uint64
	Time           int64
	GUID           [16]byte
	Clock, Flags   uint32
}
type traceProperties struct {
	Wnode                                                       traceWnode
	BufferSize, MinimumBuffers, MaximumBuffers, MaximumFileSize uint32
	Mode, FlushTimer, EnableFlags, AgeLimit                     uint32
	Buffers, Free, Lost, Written, LogLost, RealtimeLost         uint32
	Thread                                                      uintptr
	FileOffset, NameOffset                                      uint32
}
type traceBuffer struct {
	Props traceProperties
	Name  [1024]uint16
	File  [1024]uint16
}

func newTraceBuffer() *traceBuffer {
	b := &traceBuffer{}
	b.Props.Wnode.Size = uint32(unsafe.Sizeof(*b))
	b.Props.Wnode.Flags = 0x00020000 // WNODE_FLAG_TRACED_GUID
	b.Props.NameOffset = uint32(unsafe.Offsetof(b.Name))
	b.Props.FileOffset = uint32(unsafe.Offsetof(b.File))
	return b
}

func traceString(b *traceBuffer, offset uint32) string {
	// Read through a bounded byte view; offsets are supplied by Windows.
	if offset%2 != 0 || offset >= uint32(unsafe.Sizeof(*b)) {
		return ""
	}
	units := unsafe.Slice((*uint16)(unsafe.Add(unsafe.Pointer(b), offset)), (int(unsafe.Sizeof(*b))-int(offset))/2)
	return syscall.UTF16ToString(units)
}

func rotateSystemTrace(directory, nextDirectory string) error {
	advapi := syscall.NewLazyDLL("advapi32.dll")
	buffers := make([]*traceBuffer, 1024)
	pointers := make([]*traceProperties, len(buffers))
	for i := range buffers {
		buffers[i] = newTraceBuffer()
		pointers[i] = &buffers[i].Props
	}
	var count uint32
	code, _, _ := advapi.NewProc("QueryAllTracesW").Call(uintptr(unsafe.Pointer(&pointers[0])), uintptr(len(pointers)), uintptr(unsafe.Pointer(&count)))
	if code != 0 {
		return fmt.Errorf("查询抓包输出会话: %w", syscall.Errno(code))
	}
	var owned *traceBuffer
	for i := uint32(0); i < count && int(i) < len(buffers); i++ {
		b := buffers[i]
		file := traceString(b, b.Props.FileOffset)
		if file != "" && strings.EqualFold(filepath.Clean(filepath.Dir(file)), filepath.Clean(directory)) {
			if owned != nil {
				return fmt.Errorf("本次抓包目录对应多个输出会话，未切换任何会话")
			}
			owned = b
		}
	}
	if owned == nil {
		return fmt.Errorf("找不到本工具拥有的系统抓包输出会话，当前抓包继续运行")
	}
	name := traceString(owned, owned.Props.NameOffset)
	logger, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	if owned.Props.Mode&0x8 != 0 {
		// NEWFILE loggers (Pktmon multi-file) require INCREMENT_FILE. Updating
		// their filename is rejected by Windows; the provider keeps running.
		update := newTraceBuffer()
		update.Props.Wnode.GUID = owned.Props.Wnode.GUID
		update.Props.FileOffset = 0
		code, _, _ = advapi.NewProc("ControlTraceW").Call(0, uintptr(unsafe.Pointer(logger)), uintptr(unsafe.Pointer(&update.Props)), 4)
		if code != 0 {
			return fmt.Errorf("系统抓包滚动文件失败，当前段继续录制: %w", syscall.Errno(code))
		}
		return nil
	}
	filename := "capture.etl"
	path := filepath.Join(nextDirectory, filename)
	encoded, err := syscall.UTF16FromString(path)
	if err != nil || len(encoded) > 1024 {
		return fmt.Errorf("分段保存路径过长或无效")
	}
	update := newTraceBuffer()
	// Preserve the current flags, including any enabled system providers.
	update.Props.Wnode.GUID = owned.Props.Wnode.GUID
	update.Props.Mode = owned.Props.Mode
	update.Props.MaximumFileSize = owned.Props.MaximumFileSize
	update.Props.EnableFlags = owned.Props.EnableFlags
	copy(update.File[:], encoded)
	code, _, _ = advapi.NewProc("ControlTraceW").Call(0, uintptr(unsafe.Pointer(logger)), uintptr(unsafe.Pointer(&update.Props)), 2) // UPDATE
	if code != 0 {
		return fmt.Errorf("系统抓包切换输出失败，当前段继续录制: %w", syscall.Errno(code))
	}
	return nil
}
