package ui

import (
	"os"
	"runtime"
	"strconv"
	"strings"
)

// ANSI SGR 片段。仅在 Theme.Enabled 为 true 时输出。
const (
	reset        = "\x1b[0m"
	styleBold    = "\x1b[1m"
	styleDim     = "\x1b[2m"
	styleItalic  = "\x1b[3m"
	styleUnder   = "\x1b[4m"
	styleInverse = "\x1b[7m"

	fgRed     = "\x1b[31m"
	fgGreen   = "\x1b[32m"
	fgYellow  = "\x1b[33m"
	fgBlue    = "\x1b[34m"
	fgMagenta = "\x1b[35m"
	fgCyan    = "\x1b[36m"
	fgGray    = "\x1b[90m"
	fgWhite   = "\x1b[97m"

	boldCyan   = "\x1b[1;36m"
	boldRed    = "\x1b[1;31m"
	boldGreen  = "\x1b[1;32m"
	boldYellow = "\x1b[1;33m"
	boldWhite  = "\x1b[1;97m"

	bgRed     = "\x1b[41m"
	bgGreen   = "\x1b[42m"
	bgYellow  = "\x1b[43m"
	bgBlue    = "\x1b[44m"
	bgMagenta = "\x1b[45m"
	bgGray    = "\x1b[100m"
)

// Theme 负责按需给文本着色；Enabled=false 时所有方法原样返回。
type Theme struct {
	Enabled bool
}

// NewTheme 创建一个带默认启用状态的主题。
func NewTheme(enabled bool) *Theme {
	return &Theme{Enabled: enabled}
}

// DetectTheme 依据环境变量与 stdout 是否为 TTY 决定是否着色。
func DetectTheme() *Theme {
	return NewTheme(ColorEnabled())
}

func (t *Theme) wrap(code, s string) string {
	if t == nil || !t.Enabled || s == "" || code == "" {
		return s
	}
	return code + s + reset
}

// Bold 加粗。
func (t *Theme) Bold(s string) string { return t.wrap(styleBold, s) }

// Dim 暗色（次要信息）。
func (t *Theme) Dim(s string) string { return t.wrap(styleDim, s) }

// Italic 斜体。
func (t *Theme) Italic(s string) string { return t.wrap(styleItalic, s) }

// Underline 下划线。
func (t *Theme) Underline(s string) string { return t.wrap(styleUnder, s) }

// Accent 强调色（青色加粗），用于标题与分类。
func (t *Theme) Accent(s string) string { return t.wrap(boldCyan, s) }

// Cyan 青色。
func (t *Theme) Cyan(s string) string { return t.wrap(fgCyan, s) }

// Blue 蓝色。
func (t *Theme) Blue(s string) string { return t.wrap(fgBlue, s) }

// Magenta 品红。
func (t *Theme) Magenta(s string) string { return t.wrap(fgMagenta, s) }

// Gray 灰色。
func (t *Theme) Gray(s string) string { return t.wrap(fgGray, s) }

// OK 绿色（成功/开放）。
func (t *Theme) OK(s string) string { return t.wrap(fgGreen, s) }

// OKBold 绿色加粗。
func (t *Theme) OKBold(s string) string { return t.wrap(boldGreen, s) }

// Warn 黄色（注意/过滤）。
func (t *Theme) Warn(s string) string { return t.wrap(fgYellow, s) }

// WarnBold 黄色加粗。
func (t *Theme) WarnBold(s string) string { return t.wrap(boldYellow, s) }

// Bad 红色（危险/严重）。
func (t *Theme) Bad(s string) string { return t.wrap(fgRed, s) }

// BadBold 红色加粗。
func (t *Theme) BadBold(s string) string { return t.wrap(boldRed, s) }

// Inverse 反色，用于徽章。
func (t *Theme) Inverse(s string) string { return t.wrap(styleInverse, s) }

// Badge 生成带背景色的徽章，如 [严重]。
func (t *Theme) Badge(fg, bg, text string) string {
	if t == nil || !t.Enabled || text == "" {
		return text
	}
	return fg + bg + text + reset
}

// BadgeCritical 白字红底。
func (t *Theme) BadgeCritical(s string) string { return t.Badge(boldWhite, bgRed, s) }

// BadgeHigh 白字亮红底。
func (t *Theme) BadgeHigh(s string) string { return t.Badge(boldWhite, "\x1b[101m", s) }

// BadgeMedium 黑字黄底。
func (t *Theme) BadgeMedium(s string) string { return t.Badge("\x1b[1;30m", bgYellow, s) }

// BadgeLow 黑字绿底。
func (t *Theme) BadgeLow(s string) string { return t.Badge("\x1b[1;30m", bgGreen, s) }

// BadgeInfo 白字蓝底。
func (t *Theme) BadgeInfo(s string) string { return t.Badge(boldWhite, bgBlue, s) }

// SeverityBadge 根据风险等级返回对应颜色的徽章。
// 关闭颜色时退化为 [文本]，保证重定向到文件/管道时依然可读。
func (t *Theme) SeverityBadge(level, text string) string {
	if t == nil || !t.Enabled {
		return "[" + text + "]"
	}
	switch level {
	case "严重", "critical", "CRITICAL":
		return t.BadgeCritical(text)
	case "高", "high", "HIGH":
		return t.BadgeHigh(text)
	case "中", "medium", "MEDIUM":
		return t.BadgeMedium(text)
	case "低", "low", "LOW":
		return t.BadgeLow(text)
	default:
		return t.BadgeInfo(text)
	}
}

// ColorEnabled 判断是否应该输出 ANSI 颜色。
// 优先级：QKQ_COLOR 显式设置 > NO_COLOR > CLICOLOR_FORCE > TERM=dumb > TTY 检测。
func ColorEnabled() bool {
	if v := strings.TrimSpace(os.Getenv("QKQ_COLOR")); v != "" {
		switch strings.ToLower(v) {
		case "always", "1", "true", "yes", "on":
			return true
		case "never", "0", "false", "no", "off":
			return false
		}
	}
	// 遵循 no-color.org 约定：NO_COLOR 非空即禁用
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if v := strings.TrimSpace(os.Getenv("CLICOLOR_FORCE")); v != "" && v != "0" {
		return true
	}
	if strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return false
	}
	// 传统 Windows 控制台默认不支持 VT 序列，除非运行在 Windows Terminal 等
	if runtime.GOOS == "windows" && os.Getenv("WT_SESSION") == "" && os.Getenv("ANSICON") == "" && os.Getenv("ConEmuANSI") != "ON" {
		return false
	}
	return IsTerminal(os.Stdout)
}

// IsTerminal 判断文件是否为终端设备。
func IsTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// 终端宽度约束：过窄会破坏布局，过宽表格会散开。
const (
	MinWidth = 58
	MaxWidth = 200
)

// ClampWidth 把宽度限制在合理区间。
func ClampWidth(w int) int {
	if w < MinWidth {
		return MinWidth
	}
	if w > MaxWidth {
		return MaxWidth
	}
	return w
}

// DetectWidth 探测终端列数：QKQ_WIDTH > 终端 ioctl > COLUMNS > 100。
func DetectWidth() int {
	if v := strings.TrimSpace(os.Getenv("QKQ_WIDTH")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return ClampWidth(n)
		}
	}
	if w, ok := terminalSize(os.Stdout); ok {
		return ClampWidth(w)
	}
	if v := strings.TrimSpace(os.Getenv("COLUMNS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return ClampWidth(n)
		}
	}
	return 100
}
