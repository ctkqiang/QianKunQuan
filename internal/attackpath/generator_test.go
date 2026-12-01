package attackpath

import (
	"strings"
	"testing"

	"QianKunQuan/internal/model"
)

func TestGenerateFromPortScanStampsTarget(t *testing.T) {
	gen := NewAttackPathGenerator()

	scan := &model.ScanResult{
		Target: "10.1.1.1",
		Ports: []model.PortResult{
			{Port: 6379, State: "open", Service: model.ServiceInfo{Name: "redis"}},
			{Port: 22, State: "open", Service: model.ServiceInfo{Name: "ssh"}},
		},
	}

	paths := gen.GenerateFromPortScan(scan)
	if len(paths) == 0 {
		t.Fatalf("GenerateFromPortScan returned no paths")
	}
	for _, p := range paths {
		if p.Target != "10.1.1.1" {
			t.Fatalf("path %q target = %q, want 10.1.1.1", p.Technique, p.Target)
		}
	}

	out := gen.FormatAttackPaths(paths)
	if !strings.Contains(out, "(10.1.1.1)") {
		t.Fatalf("formatted output should contain the target: %s", out[:min(200, len(out))])
	}
}

func TestGenerateFromWebScanStampsTarget(t *testing.T) {
	gen := NewAttackPathGenerator()

	web := &model.WebScanResult{
		Target: "http://example.com",
		CMS:    "WordPress",
		WAF:    "CloudFlare",
	}

	paths := gen.GenerateFromWebScan(web)
	if len(paths) == 0 {
		t.Fatalf("GenerateFromWebScan returned no paths")
	}
	for _, p := range paths {
		if p.Target != "http://example.com" {
			t.Fatalf("path %q target = %q, want http://example.com", p.Technique, p.Target)
		}
	}
}

func TestFormatAttackPathsEmpty(t *testing.T) {
	gen := NewAttackPathGenerator()
	out := gen.FormatAttackPaths(nil)
	if !strings.Contains(out, "未生成攻击路径建议") {
		t.Fatalf("unexpected empty output: %q", out)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
