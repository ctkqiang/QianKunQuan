package cli

import (
	"flag"
	"fmt"
	"strings"
)

// scanModeProfile 描述扫描模式对超时与并发线程的调整。
type scanModeProfile struct {
	Timeout int
	Threads int
}

// scanModeProfiles 是 -m/--mode 支持的模式集合。
var scanModeProfiles = map[string]scanModeProfile{
	"default": {Timeout: 3, Threads: 200},
	"fast":    {Timeout: 2, Threads: 500},
	"sneaky":  {Timeout: 8, Threads: 10},
	"deep":    {Timeout: 5, Threads: 100},
}

// lookupScanMode 返回模式档案；default 与空字符串视为未指定。
func lookupScanMode(mode string) (scanModeProfile, bool, error) {
	name := strings.ToLower(strings.TrimSpace(mode))
	if name == "" || name == "default" {
		return scanModeProfile{}, false, nil
	}
	profile, ok := scanModeProfiles[name]
	if !ok {
		return scanModeProfile{}, false, fmt.Errorf("未知扫描模式: %s (可选: default/fast/sneaky/deep)", mode)
	}
	return profile, true, nil
}

// applyScanMode 根据模式调整超时与线程数。
// explicitlySet 记录用户显式传入的 flag 名称，显式参数优先于模式预设。
func applyScanMode(optTimeout, optThreads *int, explicitlySet map[string]bool, mode string) error {
	profile, ok, err := lookupScanMode(mode)
	if err != nil || !ok {
		return err
	}

	if !explicitlySet["timeout"] && !explicitlySet["T"] {
		*optTimeout = profile.Timeout
	}
	if !explicitlySet["threads"] && !explicitlySet["th"] {
		*optThreads = profile.Threads
	}
	return nil
}

// visitedFlags 返回用户在命令行中显式传入的 flag 名称集合。
func visitedFlags(fs *flag.FlagSet) map[string]bool {
	visited := make([]string, 0, 8)
	fs.Visit(func(f *flag.Flag) {
		visited = append(visited, f.Name)
	})
	return explicitlySetFlags(visited)
}

// explicitlySetFlags 收集用户显式传入的 flag 名称。
func explicitlySetFlags(visited []string) map[string]bool {
	set := make(map[string]bool, len(visited))
	for _, name := range visited {
		set[name] = true
	}
	return set
}
