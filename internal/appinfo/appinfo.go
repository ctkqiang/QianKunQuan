// Package appinfo 汇总运行环境信息，供 `qiankunquan env` 排查
// Termux / 交叉编译 / 数据目录 等问题使用。
package appinfo

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"QianKunQuan/internal/appdir"
	"QianKunQuan/internal/netutil"
)

// Info 是环境信息快照。
type Info struct {
	Version           string `json:"version"`
	Commit            string `json:"commit,omitempty"`
	BuildTime         string `json:"build_time,omitempty"`
	GoVersion         string `json:"go_version"`
	OS                string `json:"os"`
	Arch              string `json:"arch"`
	Termux            bool   `json:"termux"`
	DataDir           string `json:"data_dir"`
	DataDirSource     string `json:"data_dir_source"`
	DatabasePath      string `json:"database_path"`
	DatabaseExists    bool   `json:"database_exists"`
	DatabaseSize      int64  `json:"database_size_bytes"`
	ResolvConf        string `json:"resolv_conf,omitempty"`
	ResolvConfServers int    `json:"resolv_conf_servers,omitempty"`
	Timestamp         string `json:"timestamp"`
}

// BuildInfo 由 main 包的 ldflags 变量填充。
type BuildInfo struct {
	Version   string
	Commit    string
	BuildTime string
}

// Collect 收集当前运行环境信息；dataDirFlag 为 --data-dir 的原始值。
func Collect(build BuildInfo, dataDirFlag string) Info {
	dbPath, dataDir, source := appdir.ResolveDBPath(dataDirFlag)

	info := Info{
		Version:       build.Version,
		Commit:        build.Commit,
		BuildTime:     build.BuildTime,
		GoVersion:     runtime.Version(),
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		Termux:        IsTermux(),
		DataDir:       dataDir,
		DataDirSource: source,
		DatabasePath:  dbPath,
		Timestamp:     time.Now().Format(time.RFC3339),
	}

	servers, confPath := netutil.ResolvConfServers()
	info.ResolvConf = confPath
	info.ResolvConfServers = len(servers)

	if stat, err := os.Stat(dbPath); err == nil {
		info.DatabaseExists = true
		info.DatabaseSize = stat.Size()
	}

	// 数据目录不可写时提前暴露，Termux 上最常见的问题就是写错目录
	if err := checkWritable(dataDir); err != nil {
		info.DataDirSource += " (不可写: " + err.Error() + ")"
	}

	return info
}

// IsTermux 判断当前是否运行在 Termux（或兼容的 Android 终端）中。
func IsTermux() bool {
	if os.Getenv("TERMUX_VERSION") != "" {
		return true
	}
	prefix := os.Getenv("PREFIX")
	if prefix == "" {
		return false
	}
	if strings.Contains(prefix, "com.termux") {
		return true
	}
	// Andronix / UserLAnd 等衍生环境：有 Android 运行环境变量且有 $PREFIX
	return os.Getenv("ANDROID_DATA") != "" && strings.Contains(prefix, "/usr")
}

// checkWritable 尝试创建数据目录并写入探针文件。
func checkWritable(dir string) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	probe := filepath.Join(dir, ".write-test")
	if err := os.WriteFile(probe, []byte("ok"), 0644); err != nil {
		return err
	}
	return os.Remove(probe)
}
