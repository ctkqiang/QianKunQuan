package ui

import (
	"strings"
	"testing"
)

func TestRuneWidth(t *testing.T) {
	cases := []struct {
		r    rune
		want int
	}{
		{'a', 1},
		{' ', 1},
		{'—', 1},
		{'中', 2},
		{'端', 2},
		{'●', 1},
		{'█', 1},
		{'░', 1},
		{'🪷', 2}, // emoji in 1FA70-1FAFF
		{'…', 1},
		{'\u0301', 0}, // combining acute
	}
	for _, tc := range cases {
		if got := RuneWidth(tc.r); got != tc.want {
			t.Fatalf("RuneWidth(%q) = %d, want %d", tc.r, got, tc.want)
		}
	}
}

func TestWidth(t *testing.T) {
	cases := []struct {
		s    string
		want int
	}{
		{"", 0},
		{"abc", 3},
		{"端口扫描", 8},
		{"端口 scan", 9},
		{"\x1b[1;36m端口\x1b[0m", 4},
		{"\x1b[1mabc\x1b[0m def", 7},
	}
	for _, tc := range cases {
		if got := Width(tc.s); got != tc.want {
			t.Fatalf("Width(%q) = %d, want %d", tc.s, got, tc.want)
		}
	}
}

func TestStripANSI(t *testing.T) {
	cases := map[string]string{
		"plain":                       "plain",
		"\x1b[1mB\x1b[0m":             "B",
		"\x1b[38;5;208morange\x1b[0m": "orange",
		"\x1b[1;97;41m严重\x1b[0m":      "严重",
		"a\x1b[Kb":                    "ab",
		"\x1b[?25lhidden\x1b[?25h":    "hidden",
	}
	for in, want := range cases {
		if got := StripANSI(in); got != want {
			t.Fatalf("StripANSI(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTruncate(t *testing.T) {
	cases := []struct {
		in   string
		max  int
		want string
	}{
		{"abcdef", 6, "abcdef"},
		{"abcdef", 4, "abc…"},
		{"abcdef", 1, "…"},
		{"abcdef", 0, ""},
		{"端口扫描结果", 5, "端口…"},
		{"端口扫描结果", 8, "端口扫…"},
	}
	for _, tc := range cases {
		if got := Truncate(tc.in, tc.max); got != tc.want {
			t.Fatalf("Truncate(%q, %d) = %q, want %q", tc.in, tc.max, got, tc.want)
		}
	}
}

func TestPad(t *testing.T) {
	if got := PadRight("中文", 6); Width(got) != 6 || got != "中文  " {
		t.Fatalf("PadRight = %q (width %d)", got, Width(got))
	}
	if got := PadLeft("中文", 6); Width(got) != 6 || got != "  中文" {
		t.Fatalf("PadLeft = %q (width %d)", got, Width(got))
	}
	if got := PadRight("abcdef", 3); got != "abcdef" {
		t.Fatalf("PadRight should not truncate: %q", got)
	}
	if got := PadRight("\x1b[32mok\x1b[0m", 4); Width(got) != 4 {
		t.Fatalf("PadRight ANSI width = %d", Width(got))
	}
}

func TestRepeatAndFit(t *testing.T) {
	if got := Repeat('─', 12); Width(got) != 12 {
		t.Fatalf("Repeat width = %d", Width(got))
	}
	if got := Fit("中文", 6); Width(got) != 6 {
		t.Fatalf("Fit width = %d", Width(got))
	}
	if got := Fit("中文中文", 6); Width(got) != 6 || !strings.Contains(got, "…") {
		t.Fatalf("Fit truncate = %q", got)
	}
}

func TestBarAndPercent(t *testing.T) {
	if got := Bar(5, 10, 10); got != "█████░░░░░" {
		t.Fatalf("Bar = %q", got)
	}
	if got := Bar(0, 0, 4); got != "░░░░" {
		t.Fatalf("Bar empty = %q", got)
	}
	if got := Bar(20, 10, 10); got != "██████████" {
		t.Fatalf("Bar overflow = %q", got)
	}
	if got := Percent(1, 3); got != 33 {
		t.Fatalf("Percent(1,3) = %d", got)
	}
	if got := Percent(0, 0); got != 0 {
		t.Fatalf("Percent(0,0) = %d", got)
	}
	if got := Percent(5, 5); got != 100 {
		t.Fatalf("Percent(5,5) = %d", got)
	}
}

func TestUpline(t *testing.T) {
	line := Upline("left", "right", 20)
	if Width(line) != 20 {
		t.Fatalf("Upline width = %d (%q)", Width(line), line)
	}
	// 中文左半部分宽度按 2 计算
	line = Upline("目标 中文", "v1.0", 30)
	if Width(line) != 30 {
		t.Fatalf("Upline CJK width = %d (%q)", Width(line), line)
	}
	// 空间不足时不超宽
	line = Upline("一个很长很长的左侧标题", "right", 10)
	if Width(line) > 10 {
		t.Fatalf("Upline overflow: %q (width %d)", line, Width(line))
	}
}

func TestJoin(t *testing.T) {
	if got := Join(" · ", "a", "", "b"); got != "a · b" {
		t.Fatalf("Join = %q", got)
	}
	if got := Join(" · ", "", ""); got != "" {
		t.Fatalf("Join empty = %q", got)
	}
}
