package ui

import "strings"

// Bar 渲染进度条（纯文本，不含颜色），filled/total 为计数，width 为字符宽度。
func Bar(filled, total, width int) string {
	if width <= 0 {
		return ""
	}
	if total <= 0 {
		return strings.Repeat("░", width)
	}
	if filled < 0 {
		filled = 0
	}
	if filled > total {
		filled = total
	}
	n := filled * width / total
	if n > width {
		n = width
	}
	return strings.Repeat("█", n) + strings.Repeat("░", width-n)
}

// Percent 返回 0-100 的百分比整数（四舍五入）。
func Percent(part, total int) int {
	if total <= 0 {
		return 0
	}
	if part <= 0 {
		return 0
	}
	if part >= total {
		return 100
	}
	return (part*100 + total/2) / total
}

// Rule 生成一条水平分隔线，正好 width 列。
func Rule(width int, r rune) string {
	if width <= 0 {
		return ""
	}
	return Repeat(r, width)
}

// Upline 生成两端对齐的一行：左侧内容 + 填充空格 + 右侧内容。
// 当宽度不足时，优先保留左侧内容并截断右侧。
func Upline(left, right string, width int) string {
	lw := Width(left)
	rw := Width(right)
	if rw == 0 {
		return left
	}
	if lw+rw+1 > width {
		// 空间不足：截断左侧给右侧留位置
		keep := width - rw - 1
		if keep < 0 {
			return Fit(left, width)
		}
		return Fit(left, keep) + " " + right
	}
	return left + strings.Repeat(" ", width-lw-rw) + right
}

// Join 用分隔符连接多个片段，自动跳过空片段。
func Join(sep string, parts ...string) string {
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if strings.TrimSpace(StripANSI(p)) == "" {
			continue
		}
		out = append(out, p)
	}
	return strings.Join(out, sep)
}
