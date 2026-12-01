package scanner

import (
	"sort"
	"testing"
)

func TestParsePortRangePresets(t *testing.T) {
	ps := NewPortScanner(1, 10, false)

	cases := []struct {
		preset   string
		wantLen  func(int) bool
		wantDesc string
		check    func([]int) bool
	}{
		{
			preset: "common", wantLen: func(n int) bool { return n >= 50 },
			wantDesc: "common 预设至少 50 个端口",
			check:    func(p []int) bool { return containsPort(p, 80) && containsPort(p, 443) && containsPort(p, 22) },
		},
		{
			preset: "top100", wantLen: func(n int) bool { return n == 100 },
			wantDesc: "top100 预设恰好 100 个端口",
			check:    func(p []int) bool { return containsPort(p, 21) && containsPort(p, 3389) },
		},
		{
			preset: "top1000", wantLen: func(n int) bool { return n >= 1024 },
			wantDesc: "top1000 预设覆盖 1-1024",
			check: func(p []int) bool {
				for port := 1; port <= 1024; port++ {
					if !containsPort(p, port) {
						return false
					}
				}
				return true
			},
		},
		{
			preset: "full", wantLen: func(n int) bool { return n == 65535 },
			wantDesc: "full 预设为 1-65535",
			check:    func(p []int) bool { return p[0] == 1 && p[len(p)-1] == 65535 },
		},
		{
			preset: "all", wantLen: func(n int) bool { return n == 65535 },
			wantDesc: "all 预设为 1-65535",
			check:    func(p []int) bool { return p[0] == 1 && p[len(p)-1] == 65535 },
		},
	}

	for _, tc := range cases {
		ports, err := ps.ParsePortRange(tc.preset)
		if err != nil {
			t.Fatalf("ParsePortRange(%q) error = %v", tc.preset, err)
		}
		if !tc.wantLen(len(ports)) {
			t.Fatalf("ParsePortRange(%q) returned %d ports, want: %s", tc.preset, len(ports), tc.wantDesc)
		}
		if !sort.IntsAreSorted(ports) {
			t.Fatalf("ParsePortRange(%q) result is not sorted", tc.preset)
		}
		if !tc.check(ports) {
			t.Fatalf("ParsePortRange(%q) content check failed", tc.preset)
		}
	}
}

func TestParsePortRangeCustom(t *testing.T) {
	ps := NewPortScanner(1, 10, false)

	ports, err := ps.ParsePortRange("22,80,443")
	if err != nil {
		t.Fatalf("ParsePortRange(22,80,443) error = %v", err)
	}
	if len(ports) != 3 || ports[0] != 22 || ports[1] != 80 || ports[2] != 443 {
		t.Fatalf("ParsePortRange(22,80,443) = %v, want [22 80 443]", ports)
	}

	ports, err = ps.ParsePortRange("1-1000")
	if err != nil {
		t.Fatalf("ParsePortRange(1-1000) error = %v", err)
	}
	if len(ports) != 1000 || ports[0] != 1 || ports[999] != 1000 {
		t.Fatalf("ParsePortRange(1-1000) length = %d", len(ports))
	}

	if _, err := ps.ParsePortRange("not-a-port"); err == nil {
		t.Fatalf("ParsePortRange(not-a-port) expected error, got nil")
	}
	if _, err := ps.ParsePortRange("0-10"); err == nil {
		t.Fatalf("ParsePortRange(0-10) expected error, got nil")
	}
}

func TestParsePortRangeEmptyDefaultsToCommon(t *testing.T) {
	ps := NewPortScanner(1, 10, false)
	ports, err := ps.ParsePortRange("")
	if err != nil {
		t.Fatalf("ParsePortRange(\"\") error = %v", err)
	}
	if len(ports) < 50 || !containsPort(ports, 80) {
		t.Fatalf("ParsePortRange(\"\") should fall back to common ports, got %d ports", len(ports))
	}
}

func containsPort(ports []int, want int) bool {
	for _, port := range ports {
		if port == want {
			return true
		}
	}
	return false
}
