// Package appdir 负责解析乾坤圈的本地数据目录。
//
// 以前数据库路径被硬编码为相对路径 "database/cve_data.db"，
// 只要不在源码根目录运行就会在用户当前目录下新建一整套 database/ 目录，
// 在 Termux（$HOME 与 /sdcard 混合存储）上尤其容易踩坑。
//
// 解析优先级（从高到低）：
//  1. 命令行 --data-dir
//  2. 环境变量 QIANXUNQUAN_DATA_DIR
//  3. Termux：$PREFIX/var/lib/qiankunquan
//  4. XDG：$XDG_DATA_HOME/qiankunquan
//  5. 用户目录：~/.local/share/qiankunquan
//  6. 当前目录：./.qiankunquan（兜底）
package appdir

import (
	"os"
	"path/filepath"
	"strings"
)

const (
	// AppName 是数据目录名，同时用于环境变量前缀。
	AppName = "qiankunquan"

	// EnvDataDir 允许用户覆盖数据目录。
	EnvDataDir = "QIANXUNQUAN_DATA_DIR"

	// DBFileName 是 CVE 数据库文件名。
	DBFileName = "cve_data.db"
)

// Resolve 返回数据目录与解析来源（用于日志与排查）。
func Resolve(explicit string) (dir string, source string) {
	if v := strings.TrimSpace(explicit); v != "" {
		return expandHome(v), "--data-dir"
	}

	if v := strings.TrimSpace(os.Getenv(EnvDataDir)); v != "" {
		return expandHome(v), EnvDataDir
	}

	if prefix := termuxPrefix(); prefix != "" {
		return filepath.Join(prefix, "var", "lib", AppName), "$PREFIX (Termux)"
	}

	if v := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); v != "" {
		return filepath.Join(expandHome(v), AppName), "XDG_DATA_HOME"
	}

	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".local", "share", AppName), "~/.local/share"
	}

	if wd, err := os.Getwd(); err == nil && wd != "" {
		return filepath.Join(wd, "."+AppName), "当前目录"
	}

	return "." + AppName, "兜底目录"
}

// DBPath 返回数据目录下的 CVE 数据库路径。
func DBPath(dir string) string {
	return filepath.Join(dir, DBFileName)
}

// ResolveDBPath 是 Resolve + DBPath 的组合。
func ResolveDBPath(explicit string) (dbPath string, dir string, source string) {
	dir, source = Resolve(explicit)
	return DBPath(dir), dir, source
}

// termuxPrefix 在 Termux 环境下返回 $PREFIX。
func termuxPrefix() string {
	prefix := strings.TrimSpace(os.Getenv("PREFIX"))
	if prefix == "" {
		return ""
	}
	if strings.Contains(prefix, "com.termux") {
		return prefix
	}
	// 部分 Termux 衍生环境只设置 TERMUX_VERSION
	if os.Getenv("TERMUX_VERSION") != "" && strings.Contains(prefix, "/usr") {
		return prefix
	}
	return ""
}

// expandHome 展开 ~ 前缀，便于用户写 --data-dir "~/qkq"。
func expandHome(path string) string {
	if path == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			return home
		}
		return path
	}
	if strings.HasPrefix(path, "~/") || strings.HasPrefix(path, "~\\") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}
