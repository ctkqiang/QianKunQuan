package cli

import (
	"strings"
	"testing"

	"QianKunQuan/internal/model"
	"QianKunQuan/internal/ui"
)

func fixtureResult() model.ScanResult {
	ports := []model.PortResult{
		{Port: 22, Protocol: "tcp", State: "open", Service: model.ServiceInfo{Name: "ssh", Version: "2.0"}, RiskLevel: "低", Banner: "SSH-2.0-OpenSSH_9.6"},
		{Port: 53, Protocol: "tcp", State: "open", Service: model.ServiceInfo{Name: "dns"}, RiskLevel: "低"},
		{Port: 445, Protocol: "tcp", State: "open", Service: model.ServiceInfo{Name: "smb"}, RiskLevel: "低"},
		{Port: 3306, Protocol: "tcp", State: "open", Service: model.ServiceInfo{Name: "mysql", Version: "9.7.1"}, RiskLevel: "低"},
		{Port: 5000, Protocol: "tcp", State: "open", Service: model.ServiceInfo{Name: "flask"}, RiskLevel: "低"},
		{Port: 5432, Protocol: "tcp", State: "open", Service: model.ServiceInfo{Name: "postgresql"}, RiskLevel: "低"},
		{Port: 6379, Protocol: "tcp", State: "open", Service: model.ServiceInfo{Name: "redis", Version: "8.8.0"}, RiskLevel: "低"},
		{Port: 8080, Protocol: "tcp", State: "open", Service: model.ServiceInfo{Name: "http-proxy", Version: "1.1"}, RiskLevel: "低"},
		{Port: 9200, Protocol: "tcp", State: "open", Service: model.ServiceInfo{Name: "elasticsearch"}, RiskLevel: "低"},
		{Port: 139, Protocol: "tcp", State: "filtered", Service: model.ServiceInfo{Name: "netbios"}},
	}
	return model.ScanResult{
		Target:        "localhost",
		HostStatus:    "在线 (::1)",
		ScanTime:      "2.525153916s",
		Ports:         ports,
		ScannedPorts:  53,
		OpenPorts:     9,
		FilteredPorts: 1,
		ClosedPorts:   43,
	}
}

func renderFixture(t *testing.T, width int) string {
	t.Helper()
	out := renderDashboard(fixtureResult(), renderOptions{
		Width:   width,
		Theme:   ui.NewTheme(false),
		Version: "2.0.0-redteam",
		Meta:    ScanMeta{PortRange: "common", Threads: 200, Timeout: 3, Mode: "default"},
		Index:   1,
		Total:   1,
	})
	t.Logf("dashboard @ %d cols:\n%s", width, out)
	return out
}

func TestDashboardFitsWidth(t *testing.T) {
	for _, width := range []int{ui.MinWidth, 60, 72, 92, 100, 120, ui.MaxWidth} {
		out := renderFixture(t, width)
		for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
			if got := ui.Width(line); got > width {
				t.Fatalf("width %d: line exceeds terminal width (%d): %q", width, got, line)
			}
		}
	}
}

func TestDashboardContainsKeySections(t *testing.T) {
	out := renderFixture(t, 100)

	for _, want := range []string{
		"乾坤圈",
		"端口侦察",
		"localhost",
		"localhost",
		"22/tcp",
		"6379/tcp",
		"9200/tcp",
		"远程访问",
		"Web 服务",
		"数据库",
		"文件共享",
		"基础设施",
		"被过滤",
		"未发现已知 CVE 漏洞",
		"qiankunquan vuln -s",
		"9",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("dashboard missing %q\n%s", want, out)
		}
	}
}

func TestDashboardGroupsPorts(t *testing.T) {
	out := renderFixture(t, 120)

	// 分组顺序：远程访问 -> Web 服务 -> 数据库 -> 文件共享 -> 基础设施
	order := []string{"远程访问", "Web 服务", "数据库", "文件共享", "基础设施"}
	last := -1
	for _, name := range order {
		idx := strings.Index(out, name)
		if idx < 0 {
			t.Fatalf("missing category %q\n%s", name, out)
		}
		if idx < last {
			t.Fatalf("category %q out of order\n%s", name, out)
		}
		last = idx
	}
}

func TestDashboardNoANSIWhenDisabled(t *testing.T) {
	out := renderFixture(t, 100)
	if strings.Contains(out, "\x1b[") {
		t.Fatalf("plain dashboard should not contain ANSI escapes")
	}
}

func TestDashboardCVEBlock(t *testing.T) {
	result := fixtureResult()
	for i := range result.Ports {
		if result.Ports[i].Port == 6379 {
			result.Ports[i].CVEs = []model.CVEDetail{
				{CVEID: "CVE-2022-0543", Score: 10.0, Summary: "Redis Lua sandbox escape on Debian/Ubuntu"},
				{CVEID: "CVE-2021-41099", Score: 8.8, Summary: "Integer overflow in handling SETRANGE"},
			}
			result.Ports[i].RiskLevel = "严重"
		}
	}

	out := renderDashboard(result, renderOptions{
		Width:   120,
		Theme:   ui.NewTheme(false),
		Version: "2.0.0-redteam",
		Meta:    ScanMeta{PortRange: "common", Threads: 200, Timeout: 3, Mode: "default"},
		Index:   1,
		Total:   1,
	})
	t.Logf("CVE dashboard:\n%s", out)

	for _, want := range []string{"CVE-2022-0543", "CVE-2021-41099", "10.0", "严重"} {
		if !strings.Contains(out, want) {
			t.Fatalf("CVE dashboard missing %q\n%s", want, out)
		}
	}
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if got := ui.Width(line); got > 120 {
			t.Fatalf("CVE dashboard line exceeds width: %q", line)
		}
	}
}

func TestSanitizeBanner(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{"ssh with binary kex", "SSH-2.0-OpenSSH_10.5\r\n\x00\x01\xff\xfe garbage \x00", "SSH-2.0-OpenSSH_10.5"},
		{"http multiline", "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nDate: now\r\n", "HTTP/1.1 200 OK Server: nginx/1.24.0 Date: now"},
		{"redis inline protocol", "+PONG\r\n$6400\r\n# Server\r\nredis_version:8.8.0\r\n", "# Server redis_version:8.8.0"},
		{"mysql handshake binary", "\x00\x00\x00\x4a\x0a9.7.1\x00\x1b\x00\x00\x00\xff\xff\xff\xff", ""},
		{"binary prefix is noise", "HY1\x00\x01\xff\xfeGARBAGE", ""},
		{"whitespace only", "   \r\n\t", ""},
		{"empty", "", ""},
		{"ansi escaped", "\x1b[31mSSH-2.0-Server\x1b[0m", "SSH-2.0-Server"},
	}
	for _, tc := range cases {
		if got := sanitizeBanner(tc.raw); got != tc.want {
			t.Fatalf("%s: sanitizeBanner() = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestServiceCategory(t *testing.T) {
	cases := []struct {
		port    int
		service string
		want    string
	}{
		{22, "ssh", "远程访问"},
		{6379, "redis", "数据库"},
		{9200, "elasticsearch", "数据库"},
		{8080, "http-proxy", "Web 服务"},
		{445, "smb", "文件共享"},
		{53, "dns", "基础设施"},
		{5672, "amqp", "消息与调度"},
		{2375, "docker", "监控与运维"},
		{12345, "unknown-12345", "其他"},
		{22, "", "远程访问"}, // 仅按端口兜底
	}
	for _, tc := range cases {
		got, _ := serviceCategory(tc.port, tc.service)
		if got != tc.want {
			t.Fatalf("serviceCategory(%d, %q) = %q, want %q", tc.port, tc.service, got, tc.want)
		}
	}
}
