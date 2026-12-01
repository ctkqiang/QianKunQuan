package appdir

import (
	"path/filepath"
	"strings"
	"testing"
)

// clearEnv 清空所有会影响解析的环境变量。
func clearEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{EnvDataDir, "XDG_DATA_HOME", "PREFIX", "TERMUX_VERSION"} {
		t.Setenv(key, "")
	}
}

func TestResolvePriority(t *testing.T) {
	clearEnv(t)
	home := t.TempDir()
	t.Setenv("HOME", home)

	explicit := filepath.Join(home, "custom")
	dir, source := Resolve(explicit)
	if dir != explicit || source != "--data-dir" {
		t.Fatalf("Resolve(explicit) = %q, %q", dir, source)
	}

	t.Setenv(EnvDataDir, filepath.Join(home, "from-env"))
	dir, source = Resolve("")
	if dir != filepath.Join(home, "from-env") || source != EnvDataDir {
		t.Fatalf("Resolve(env) = %q, %q", dir, source)
	}

	// --data-dir 依然优先于环境变量
	dir, _ = Resolve(explicit)
	if dir != explicit {
		t.Fatalf("explicit dir should win over env, got %q", dir)
	}
}

func TestResolveTermux(t *testing.T) {
	clearEnv(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("PREFIX", "/data/data/com.termux/files/usr")

	dir, source := Resolve("")
	want := "/data/data/com.termux/files/usr/var/lib/qiankunquan"
	if dir != want {
		t.Fatalf("Resolve(termux) = %q, want %q", dir, want)
	}
	if !strings.Contains(source, "Termux") {
		t.Fatalf("Resolve(termux) source = %q", source)
	}

	if DBPath(dir) != filepath.Join(want, "cve_data.db") {
		t.Fatalf("DBPath = %q", DBPath(dir))
	}
}

func TestResolveXDGAndHome(t *testing.T) {
	clearEnv(t)
	home := t.TempDir()
	t.Setenv("HOME", home)

	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "xdg"))
	dir, source := Resolve("")
	if dir != filepath.Join(home, "xdg", AppName) || source != "XDG_DATA_HOME" {
		t.Fatalf("Resolve(xdg) = %q, %q", dir, source)
	}

	t.Setenv("XDG_DATA_HOME", "")
	dir, _ = Resolve("")
	if dir != filepath.Join(home, ".local", "share", AppName) {
		t.Fatalf("Resolve(home) = %q", dir)
	}
}

func TestExpandHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	if got := expandHome("~/qkq"); got != filepath.Join(home, "qkq") {
		t.Fatalf("expandHome(~/qkq) = %q", got)
	}
	if got := expandHome("/abs/path"); got != "/abs/path" {
		t.Fatalf("expandHome(/abs/path) = %q", got)
	}
}
