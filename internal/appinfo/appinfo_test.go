package appinfo

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCollectDefaults(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("QIANXUNQUAN_DATA_DIR", "")
	t.Setenv("PREFIX", "")
	t.Setenv("TERMUX_VERSION", "")
	t.Setenv("ANDROID_DATA", "")

	info := Collect(BuildInfo{Version: "9.9.9", Commit: "abc1234", BuildTime: "2026-01-01"}, "")

	if info.Version != "9.9.9" || info.Commit != "abc1234" {
		t.Fatalf("build info not propagated: %+v", info)
	}
	if info.Termux {
		t.Fatalf("Termux should be false in a normal shell")
	}
	if info.DataDir != filepath.Join(home, ".local", "share", "qiankunquan") {
		t.Fatalf("DataDir = %q", info.DataDir)
	}
	if info.DatabasePath != filepath.Join(info.DataDir, "cve_data.db") {
		t.Fatalf("DatabasePath = %q", info.DatabasePath)
	}
	if info.DatabaseExists {
		t.Fatalf("DatabaseExists should be false on a fresh HOME")
	}
	if info.GoVersion == "" || info.OS == "" || info.Arch == "" {
		t.Fatalf("runtime info missing: %+v", info)
	}
}

func TestCollectTermuxLayout(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("QIANXUNQUAN_DATA_DIR", "")
	t.Setenv("PREFIX", "/data/data/com.termux/files/usr")
	t.Setenv("TERMUX_VERSION", "0.118")

	info := Collect(BuildInfo{Version: "dev"}, "")
	if !info.Termux {
		t.Fatalf("Termux should be detected from TERMUX_VERSION")
	}
	want := "/data/data/com.termux/files/usr/var/lib/qiankunquan"
	if info.DataDir != want {
		t.Fatalf("DataDir = %q, want %q", info.DataDir, want)
	}
}

func TestIsTermuxVariants(t *testing.T) {
	t.Setenv("TERMUX_VERSION", "")
	t.Setenv("ANDROID_DATA", "")
	t.Setenv("PREFIX", "")
	if IsTermux() {
		t.Fatalf("no env should not be Termux")
	}

	t.Setenv("PREFIX", "/usr/local")
	if IsTermux() {
		t.Fatalf("plain PREFIX without android env should not be Termux")
	}

	t.Setenv("ANDROID_DATA", "/data")
	if !IsTermux() {
		t.Fatalf("PREFIX + ANDROID_DATA should be treated as Termux-like")
	}
}

func TestCollectExplicitDataDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	explicit := filepath.Join(home, "custom-data")

	info := Collect(BuildInfo{Version: "dev"}, explicit)
	if info.DataDir != explicit {
		t.Fatalf("DataDir = %q, want %q", info.DataDir, explicit)
	}

	// Collect 会验证可写性并创建目录
	if _, err := os.Stat(explicit); err != nil {
		t.Fatalf("data dir should be created: %v", err)
	}
}
