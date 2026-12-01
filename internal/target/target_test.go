package target

import (
	"strings"
	"testing"
)

func mustExpand(t *testing.T, spec string, maxHosts int) []string {
	t.Helper()
	hosts, err := Expand(spec, maxHosts)
	if err != nil {
		t.Fatalf("Expand(%q) error = %v", spec, err)
	}
	return hosts
}

func TestExpandSingleAndDomain(t *testing.T) {
	hosts := mustExpand(t, "127.0.0.1", 0)
	if len(hosts) != 1 || hosts[0] != "127.0.0.1" {
		t.Fatalf("Expand single = %v", hosts)
	}

	hosts = mustExpand(t, "https://example.com:8443/login", 0)
	if len(hosts) != 1 || hosts[0] != "example.com" {
		t.Fatalf("Expand url = %v", hosts)
	}
}

func TestExpandCIDR(t *testing.T) {
	hosts := mustExpand(t, "10.0.0.0/30", 0)
	want := []string{"10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.3"}
	if len(hosts) != len(want) {
		t.Fatalf("Expand(/30) = %v", hosts)
	}
	for i := range want {
		if hosts[i] != want[i] {
			t.Fatalf("Expand(/30)[%d] = %q, want %q", i, hosts[i], want[i])
		}
	}

	hosts = mustExpand(t, "192.168.1.0/24", 0)
	if len(hosts) != 256 {
		t.Fatalf("Expand(/24) = %d hosts, want 256", len(hosts))
	}
	if hosts[0] != "192.168.1.0" || hosts[255] != "192.168.1.255" {
		t.Fatalf("Expand(/24) endpoints = %q, %q", hosts[0], hosts[255])
	}
}

func TestExpandIPRange(t *testing.T) {
	hosts := mustExpand(t, "192.168.1.10-12", 0)
	want := []string{"192.168.1.10", "192.168.1.11", "192.168.1.12"}
	if strings.Join(hosts, ",") != strings.Join(want, ",") {
		t.Fatalf("Expand(range) = %v", hosts)
	}

	hosts = mustExpand(t, "192.168.1.1-192.168.1.3", 0)
	if strings.Join(hosts, ",") != "192.168.1.1,192.168.1.2,192.168.1.3" {
		t.Fatalf("Expand(full range) = %v", hosts)
	}
}

func TestExpandMixedAndDedup(t *testing.T) {
	hosts := mustExpand(t, "example.com, example.com 10.0.0.1;10.0.0.0/31", 0)
	want := []string{"example.com", "10.0.0.1", "10.0.0.0"}
	if strings.Join(hosts, ",") != strings.Join(want, ",") {
		t.Fatalf("Expand(mixed) = %v, want %v", hosts, want)
	}
}

func TestExpandLimitsAndErrors(t *testing.T) {
	if _, err := Expand("10.0.0.0/8", 256); err == nil {
		t.Fatalf("Expand(/8) with maxHosts 256 should fail")
	}

	if _, err := Expand("", 0); err == nil {
		t.Fatalf("Expand(empty) should fail")
	}

	if _, err := Expand("10.0.0.0/24", 100); err == nil {
		t.Fatalf("Expand(/24) with maxHosts 100 should fail")
	}

	if _, err := Expand("2001:db8::/64", 0); err == nil {
		t.Fatalf("Expand(IPv6 CIDR) should fail with a clear error")
	}

	if _, err := Expand("10.0.0.9-3", 0); err == nil {
		t.Fatalf("Expand(reversed range) should fail")
	}
}

func TestExpandKeepsDefaultLimit(t *testing.T) {
	// maxHosts <= 0 时应回落到默认上限，/16 会超限
	if _, err := Expand("10.0.0.0/16", 0); err == nil {
		t.Fatalf("Expand(/16) should exceed the default max hosts limit")
	}
}
