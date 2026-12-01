package scanner

import (
	"sort"
	"strings"

	"QianKunQuan/internal/model"
)

// 本文件实现文档中承诺的端口预设：common / top100 / top1000 / full。
// 预设只使用端口号这一事实性数据，按端口号升序返回，保证输出稳定可复现。

// Top100Ports 返回最常见的 100 个 TCP 端口（跨 Web、数据库、远程管理、
// 中间件、容器编排等场景）。列表按端口号升序。
func Top100Ports() []int {
	return append([]int(nil), top100Ports...)
}

// Top1000Ports 返回 1-1024 全端口 + 常用高位端口，用于“快速但覆盖面广”的扫描。
func Top1000Ports() []int {
	ports := make([]int, 0, 1024+len(top100Ports)+len(model.CommonPorts))
	for p := 1; p <= 1024; p++ {
		ports = append(ports, p)
	}
	ports = append(ports, top100Ports...)
	ports = append(ports, model.CommonPortsList()...)
	return dedupSort(ports)
}

// AllPorts 返回 1-65535 全端口。
func AllPorts() []int {
	ports := make([]int, 0, 65535)
	for p := 1; p <= 65535; p++ {
		ports = append(ports, p)
	}
	return ports
}

// ParsePortPreset 判断关键字是否属于内置端口预设。
// 第二个返回值表示是否命中预设。
func ParsePortPreset(portRange string) ([]int, bool) {
	switch strings.ToLower(strings.TrimSpace(portRange)) {
	case "", "common", "default":
		return CommonPorts(), true
	case "top100", "top-100":
		return Top100Ports(), true
	case "top1000", "top-1000":
		return Top1000Ports(), true
	case "all", "full", "1-65535", "1-65536":
		return AllPorts(), true
	}
	return nil, false
}

// CommonPorts 返回内置常见端口列表（升序，约 50 个）。
func CommonPorts() []int {
	return dedupSort(model.CommonPortsList())
}

func dedupSort(ports []int) []int {
	if len(ports) == 0 {
		return ports
	}
	seen := make(map[int]struct{}, len(ports))
	unique := make([]int, 0, len(ports))
	for _, port := range ports {
		if _, ok := seen[port]; ok {
			continue
		}
		seen[port] = struct{}{}
		unique = append(unique, port)
	}
	sort.Ints(unique)
	return unique
}

// top100Ports 为 Top100Ports 的数据源，按端口号升序。
var top100Ports = []int{
	20, 21, 22, 23, 25, 53, 69, 80, 81, 88,
	110, 111, 113, 119, 123, 135, 137, 138, 139, 143,
	161, 162, 179, 199, 389, 443, 445, 465, 500, 512,
	513, 514, 515, 520, 548, 554, 587, 623, 631, 636,
	646, 873, 902, 989, 990, 993, 995, 1025, 1080, 1099,
	1214, 1241, 1352, 1433, 1434, 1521, 1701, 1723, 1741, 1755,
	1812, 1813, 1883, 1900, 2049, 2121, 2181, 2222, 2323, 2375,
	2376, 3000, 3128, 3260, 3306, 3389, 3478, 3690, 4000, 4369,
	4444, 4505, 4506, 5000, 5222, 5353, 5432, 5555, 5601, 5672,
	5800, 5900, 5901, 5984, 5985, 5986, 6000, 6379, 6443, 7001,
}
