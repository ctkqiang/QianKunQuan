//go:build !unix && !windows

package ui

import "os"

// terminalSize 在未支持的平台上不可用，回退到 COLUMNS 或默认宽度。
func terminalSize(f *os.File) (int, bool) {
	return 0, false
}
