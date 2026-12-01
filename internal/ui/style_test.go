package ui

import (
	"strings"
	"testing"
)

func TestThemeDisabledPassthrough(t *testing.T) {
	theme := NewTheme(false)
	if got := theme.Bold("x"); got != "x" {
		t.Fatalf("Bold disabled = %q", got)
	}
	if got := theme.BadgeCritical("严重"); got != "严重" {
		t.Fatalf("Badge disabled = %q", got)
	}
	if got := theme.SeverityBadge("严重", "严重"); got != "[严重]" {
		t.Fatalf("SeverityBadge disabled should bracket text, got %q", got)
	}
}

func TestThemeEnabledKeepsWidth(t *testing.T) {
	theme := NewTheme(true)

	cases := []string{
		theme.Bold("端口"),
		theme.Accent("端口扫描"),
		theme.OK("开放"),
		theme.Dim("—"),
		theme.BadgeCritical("严重"),
		theme.BadgeHigh("高"),
		theme.BadgeMedium("中"),
		theme.BadgeLow("低"),
		theme.Inverse("反色"),
	}
	originals := []string{"端口", "端口扫描", "开放", "—", "严重", "高", "中", "低", "反色"}

	for i, styled := range cases {
		if !strings.Contains(styled, "\x1b[") {
			t.Fatalf("case %d should contain ANSI: %q", i, styled)
		}
		if got, want := StripANSI(styled), originals[i]; got != want {
			t.Fatalf("case %d strip = %q, want %q", i, got, want)
		}
		if Width(styled) != Width(originals[i]) {
			t.Fatalf("case %d width = %d, want %d", i, Width(styled), Width(originals[i]))
		}
	}
}

func TestSeverityBadgeColors(t *testing.T) {
	theme := NewTheme(true)

	if got := theme.SeverityBadge("严重", "严重"); !strings.Contains(got, "41m") {
		t.Fatalf("critical badge should use red background: %q", got)
	}
	if got := theme.SeverityBadge("高", "高"); !strings.Contains(got, "101m") {
		t.Fatalf("high badge should use bright red background: %q", got)
	}
	if got := theme.SeverityBadge("中", "中"); !strings.Contains(got, "43m") {
		t.Fatalf("medium badge should use yellow background: %q", got)
	}
	if got := theme.SeverityBadge("低", "低"); !strings.Contains(got, "42m") {
		t.Fatalf("low badge should use green background: %q", got)
	}
	if got := theme.SeverityBadge("未知", "未知"); !strings.Contains(got, "44m") {
		t.Fatalf("unknown badge should use blue background: %q", got)
	}
}

func TestColorEnabledEnv(t *testing.T) {
	clearColorEnv(t)
	if ColorEnabled() {
		t.Fatalf("non-TTY stdout should disable color by default")
	}

	t.Setenv("QKQ_COLOR", "always")
	if !ColorEnabled() {
		t.Fatalf("QKQ_COLOR=always should force color")
	}

	// 显式设置优先级最高
	t.Setenv("NO_COLOR", "1")
	if !ColorEnabled() {
		t.Fatalf("QKQ_COLOR=always should win over NO_COLOR")
	}

	t.Setenv("QKQ_COLOR", "never")
	if ColorEnabled() {
		t.Fatalf("QKQ_COLOR=never should disable color")
	}

	t.Setenv("QKQ_COLOR", "")
	t.Setenv("NO_COLOR", "")
	t.Setenv("CLICOLOR_FORCE", "1")
	if !ColorEnabled() {
		t.Fatalf("CLICOLOR_FORCE should enable color")
	}

	t.Setenv("CLICOLOR_FORCE", "")
	t.Setenv("TERM", "dumb")
	if ColorEnabled() {
		t.Fatalf("TERM=dumb should disable color")
	}
}

func TestClampWidth(t *testing.T) {
	if got := ClampWidth(10); got != MinWidth {
		t.Fatalf("ClampWidth(10) = %d", got)
	}
	if got := ClampWidth(500); got != MaxWidth {
		t.Fatalf("ClampWidth(500) = %d", got)
	}
	if got := ClampWidth(100); got != 100 {
		t.Fatalf("ClampWidth(100) = %d", got)
	}
}

func TestDetectWidthEnv(t *testing.T) {
	t.Setenv("QKQ_WIDTH", "80")
	if got := DetectWidth(); got != 80 {
		t.Fatalf("DetectWidth() = %d, want 80", got)
	}

	t.Setenv("QKQ_WIDTH", "not-a-number")
	t.Setenv("COLUMNS", "120")
	if got := DetectWidth(); got != 120 {
		t.Fatalf("DetectWidth() fallback = %d, want 120", got)
	}

	t.Setenv("COLUMNS", "")
	if got := DetectWidth(); got != 100 {
		t.Fatalf("DetectWidth() default = %d, want 100", got)
	}
}

func TestIsTerminalNil(t *testing.T) {
	if IsTerminal(nil) {
		t.Fatalf("nil file should not be a terminal")
	}
}

func clearColorEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{"QKQ_COLOR", "NO_COLOR", "CLICOLOR_FORCE", "TERM", "WT_SESSION", "ANSICON", "ConEmuANSI", "QKQ_WIDTH", "COLUMNS"} {
		t.Setenv(key, "")
	}
}
