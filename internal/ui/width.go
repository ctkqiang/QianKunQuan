// Package ui 提供终端渲染基础能力：显示宽度计算、ANSI 着色、
// 终端尺寸探测与进度行。不引入 TUI 框架，保证在 Termux/Android 上零依赖可用。
package ui

import (
	"strings"
	"unicode"
)

// RuneWidth 返回单个字符在终端中的显示宽度。
// CJK 汉字、全角符号与 emoji 占 2 列，组合附加符号占 0 列。
func RuneWidth(r rune) int {
	if r == 0 {
		return 0
	}
	if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || r == 0x200B {
		return 0
	}
	if isWide(r) {
		return 2
	}
	return 1
}

func isWide(r rune) bool {
	switch {
	case r >= 0x1100 && r <= 0x115F, // Hangul Jamo
		r >= 0x2E80 && r <= 0x303E, // CJK 部首与标点
		r >= 0x3041 && r <= 0x33FF, // 假名、CJK 兼容区
		r >= 0x3400 && r <= 0x4DBF,
		r >= 0x4E00 && r <= 0x9FFF, // CJK 统一汉字
		r >= 0xA000 && r <= 0xA4CF,
		r >= 0xA960 && r <= 0xA97F,
		r >= 0xAC00 && r <= 0xD7A3, // 谚文音节
		r >= 0xF900 && r <= 0xFAFF, // CJK 兼容汉字
		r >= 0xFE10 && r <= 0xFE19,
		r >= 0xFE30 && r <= 0xFE6F,
		r >= 0xFF00 && r <= 0xFF60, // 全角 ASCII
		r >= 0xFFE0 && r <= 0xFFE6,
		r >= 0x1F300 && r <= 0x1F64F, // emoji
		r >= 0x1F900 && r <= 0x1F9FF,
		r >= 0x1FA70 && r <= 0x1FAFF,
		r >= 0x20000 && r <= 0x3FFFD:
		return true
	}
	return false
}

// Width 返回字符串的显示宽度，自动忽略 ANSI 转义序列。
func Width(s string) int {
	w := 0
	for _, r := range StripANSI(s) {
		w += RuneWidth(r)
	}
	return w
}

// StripANSI 移除 SGR 等 CSI 转义序列。
func StripANSI(s string) string {
	if !strings.ContainsRune(s, 0x1b) {
		return s
	}
	runes := []rune(s)
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if r != 0x1b {
			b.WriteRune(r)
			continue
		}
		if i+1 < len(runes) && runes[i+1] == '[' {
			// CSI: ESC [ 参数... 终止符(0x40-0x7e)
			i += 2
			for i < len(runes) && !(runes[i] >= 0x40 && runes[i] <= 0x7e) {
				i++
			}
			continue
		}
		// 两字节转义序列：ESC + 单字符
		i++
	}
	return b.String()
}

// Truncate 按显示宽度截断字符串，超出时追加省略号。
// 注意：入参不应包含 ANSI 转义序列（本函数按可见字符裁剪）。
func Truncate(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if Width(s) <= max {
		return s
	}
	if max == 1 {
		return "…"
	}
	var b strings.Builder
	w := 0
	for _, r := range s {
		rw := RuneWidth(r)
		if w+rw > max-1 {
			break
		}
		b.WriteRune(r)
		w += rw
	}
	b.WriteString("…")
	return b.String()
}

// PadRight 用空格把字符串补齐到指定显示宽度。
func PadRight(s string, width int) string {
	if pad := width - Width(s); pad > 0 {
		return s + strings.Repeat(" ", pad)
	}
	return s
}

// PadLeft 左补空格，使字符串右对齐到指定显示宽度。
func PadLeft(s string, width int) string {
	if pad := width - Width(s); pad > 0 {
		return strings.Repeat(" ", pad) + s
	}
	return s
}

// Repeat 返回由 rune 组成的、显示宽度约为 width 的字符串（用于分隔线/进度条）。
func Repeat(r rune, width int) string {
	if width <= 0 {
		return ""
	}
	rw := RuneWidth(r)
	if rw <= 0 {
		rw = 1
	}
	return strings.Repeat(string(r), width/rw)
}

// Fit 把字符串裁剪或补齐到恰好 width 列。
func Fit(s string, width int) string {
	return PadRight(Truncate(s, width), width)
}
