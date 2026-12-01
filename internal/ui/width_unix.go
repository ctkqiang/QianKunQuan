//go:build unix

package ui

import (
	"os"

	"golang.org/x/sys/unix"
)

// terminalSize 通过 TIOCGWINSZ 获取终端列数（Linux/macOS/Android/Termux 通用）。
func terminalSize(f *os.File) (int, bool) {
	if f == nil {
		return 0, false
	}
	ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil || ws == nil || ws.Col == 0 {
		return 0, false
	}
	return int(ws.Col), true
}
