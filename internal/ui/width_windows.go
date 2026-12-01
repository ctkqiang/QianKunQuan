//go:build windows

package ui

import (
	"os"

	"golang.org/x/sys/windows"
)

// terminalSize 通过 ConsoleScreenBufferInfo 获取终端列数。
func terminalSize(f *os.File) (int, bool) {
	if f == nil {
		return 0, false
	}
	var info windows.ConsoleScreenBufferInfo
	if err := windows.GetConsoleScreenBufferInfo(windows.Handle(f.Fd()), &info); err != nil {
		return 0, false
	}
	width := int(info.Window.Right-info.Window.Left) + 1
	if width <= 0 {
		return 0, false
	}
	return width, true
}
