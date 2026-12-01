package ui

import (
	"bytes"
	"strings"
	"testing"
)

func TestProgressDisabledWritesNothing(t *testing.T) {
	var buf bytes.Buffer
	p := NewProgress(&buf, 100, false)

	p.Start("扫描 localhost", 10)
	p.Tick(1)
	p.Done()

	if buf.Len() != 0 {
		t.Fatalf("disabled progress wrote %q", buf.String())
	}
}

func TestProgressEnabledWritesLine(t *testing.T) {
	var buf bytes.Buffer
	p := NewProgress(&buf, 100, true)

	p.Start("localhost", 100)
	out := buf.String()
	if !strings.HasPrefix(out, "\r") {
		t.Fatalf("progress should start with carriage return: %q", out)
	}
	if !strings.Contains(out, "0/100") || !strings.Contains(out, "扫描 localhost") {
		t.Fatalf("progress line missing counters: %q", out)
	}

	// 节流期间不重绘，完成数达到总数时必须刷新
	for i := 1; i <= 100; i++ {
		p.Tick(10)
	}
	out = buf.String()
	if !strings.Contains(out, "100/100") {
		t.Fatalf("progress should reflect final tick: %q", out)
	}

	buf.Reset()
	p.Done()
	if buf.String() != "\r\x1b[K" {
		t.Fatalf("Done should clear the line, got %q", buf.String())
	}
}

func TestProgressLineFitsWidth(t *testing.T) {
	for _, width := range []int{58, 80, 100, 160} {
		var buf bytes.Buffer
		p := NewProgress(&buf, width, true)
		p.Start("10.0.0.255 的一个很长很长的主机名字", width)
		line := strings.TrimPrefix(strings.TrimSuffix(buf.String(), "\x1b[K"), "\r")
		if w := Width(line); w > width {
			t.Fatalf("width %d: line width %d exceeds terminal (%q)", width, w, line)
		}
	}
}
