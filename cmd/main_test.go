package main

import (
	"testing"

	"QianKunQuan/internal/model"
)

func TestNewScanProgressGating(t *testing.T) {
	t.Setenv("QKQ_PROGRESS", "")

	if p := newScanProgress(&model.ScanOptions{OutputFormat: "json"}); p != nil {
		t.Fatalf("json output should not render progress")
	}
	if p := newScanProgress(&model.ScanOptions{OutputFormat: "csv"}); p != nil {
		t.Fatalf("csv output should not render progress")
	}
	if p := newScanProgress(&model.ScanOptions{OutputFormat: "text", OutputFile: "out.txt"}); p != nil {
		t.Fatalf("file output should not render progress")
	}
	// 测试环境 stdout 不是 TTY，默认不输出
	if p := newScanProgress(&model.ScanOptions{OutputFormat: "text"}); p != nil {
		t.Fatalf("non-TTY should not render progress by default")
	}
	// verbose 模式不输出进度（避免和日志打架）
	if p := newProgress(true); p != nil {
		t.Fatalf("verbose mode should not render progress")
	}

	t.Setenv("QKQ_PROGRESS", "always")
	if p := newScanProgress(&model.ScanOptions{OutputFormat: "text"}); p == nil {
		t.Fatalf("QKQ_PROGRESS=always should force progress")
	}

	t.Setenv("QKQ_PROGRESS", "never")
	if p := newScanProgress(&model.ScanOptions{OutputFormat: "text"}); p != nil {
		t.Fatalf("QKQ_PROGRESS=never should disable progress")
	}
}
