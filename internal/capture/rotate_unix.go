//go:build !windows

package capture

import "fmt"

func rotateSystemTrace(directory, nextDirectory string) error {
	return fmt.Errorf("系统滚动抓包仅支持 Windows")
}
