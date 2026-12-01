// Package target 负责把用户输入的目标表达式展开为具体主机列表。
//
// 帮助文档里一直写着 `full -t 192.168.1.0/24`，但旧实现会把 CIDR
// 当成普通主机名直接去解析，导致整段网段被静默忽略。这里提供统一的展开逻辑。
package target

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// DefaultMaxHosts 是单次扫描展开主机的默认上限，避免一个 /8 把机器扫崩。
const DefaultMaxHosts = 1024

// Expand 将目标表达式展开为主机列表。
//
// 支持写法：
//   - 单主机/域名:  example.com、10.0.0.1、http://host:8080/path
//   - CIDR:         192.168.1.0/24（包含网络地址与广播地址，与 nmap 行为一致）
//   - IP 段:        192.168.1.10-20
//   - 组合:         10.0.0.0/30,example.com（逗号/分号/空白分隔）
//
// 结果按输入顺序去重；超过 maxHosts 时报错而不是静默截断。
func Expand(spec string, maxHosts int) ([]string, error) {
	if maxHosts <= 0 {
		maxHosts = DefaultMaxHosts
	}

	tokens := splitTokens(spec)
	if len(tokens) == 0 {
		return nil, fmt.Errorf("目标为空")
	}

	seen := make(map[string]struct{}, len(tokens))
	hosts := make([]string, 0, len(tokens))

	add := func(host string) error {
		host = strings.TrimSpace(host)
		if host == "" {
			return nil
		}
		if _, ok := seen[host]; ok {
			return nil
		}
		if len(hosts) >= maxHosts {
			return fmt.Errorf("目标数量超过上限 %d，请缩小范围或用 --max-hosts 提高上限", maxHosts)
		}
		seen[host] = struct{}{}
		hosts = append(hosts, host)
		return nil
	}

	for _, token := range tokens {
		expanded, err := expandToken(token)
		if err != nil {
			return nil, err
		}
		for _, host := range expanded {
			if err := add(host); err != nil {
				return nil, err
			}
		}
	}

	if len(hosts) == 0 {
		return nil, fmt.Errorf("目标为空")
	}
	return hosts, nil
}

// splitTokens 按逗号、分号与空白切分目标表达式。
func splitTokens(spec string) []string {
	return strings.FieldsFunc(spec, func(r rune) bool {
		switch r {
		case ',', ';', ' ', '\t', '\n', '\r':
			return true
		}
		return false
	})
}

func expandToken(token string) ([]string, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, nil
	}

	// URL 形式：只取主机名
	if strings.Contains(token, "://") {
		parsed, err := url.Parse(token)
		if err != nil || parsed.Hostname() == "" {
			return nil, fmt.Errorf("无法解析目标: %s", token)
		}
		return expandToken(parsed.Hostname())
	}

	// CIDR 网段
	if strings.Contains(token, "/") {
		return expandCIDR(token)
	}

	// IP 段: 192.168.1.10-20 或 192.168.1.10-192.168.1.20
	if hosts, ok, err := expandIPRange(token); ok {
		return hosts, err
	}

	return []string{token}, nil
}

func expandCIDR(cidr string) ([]string, error) {
	ip, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf("无效的 CIDR: %s", cidr)
	}
	if ip.To4() == nil {
		return nil, fmt.Errorf("暂不支持 IPv6 网段: %s", cidr)
	}

	var hosts []string
	for current := network.IP.Mask(network.Mask); network.Contains(current); current = nextIP(current) {
		hosts = append(hosts, current.String())
		if len(hosts) > 1<<16 {
			return nil, fmt.Errorf("网段过大: %s，请拆分后扫描", cidr)
		}
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("无效的 CIDR: %s", cidr)
	}
	return hosts, nil
}

// expandIPRange 处理 10.0.0.1-20 这类简写 IP 段。
func expandIPRange(token string) ([]string, bool, error) {
	idx := strings.LastIndex(token, "-")
	if idx <= 0 {
		return nil, false, nil
	}

	startStr := token[:idx]
	endStr := token[idx+1:]

	startIP := net.ParseIP(startStr)
	if startIP == nil || startIP.To4() == nil {
		return nil, false, nil
	}
	start := startIP.To4()

	var end net.IP
	if endIP := net.ParseIP(endStr); endIP != nil && endIP.To4() != nil {
		end = endIP.To4()
	} else {
		// 简写：只给最后一个八位组
		last, err := strconv.Atoi(endStr)
		if err != nil || last < 0 || last > 255 {
			return nil, true, fmt.Errorf("无效的 IP 段: %s", token)
		}
		end = net.IPv4(start[0], start[1], start[2], byte(last)).To4()
	}

	if compareIP(start, end) > 0 {
		return nil, true, fmt.Errorf("IP 段起始地址不能大于结束地址: %s", token)
	}

	var hosts []string
	for current := start; compareIP(current, end) <= 0; current = nextIP(current) {
		hosts = append(hosts, current.String())
		if len(hosts) > 1<<16 {
			return nil, true, fmt.Errorf("IP 段过大: %s，请拆分后扫描", token)
		}
	}
	return hosts, true, nil
}

func nextIP(ip net.IP) net.IP {
	next := make(net.IP, len(ip))
	copy(next, ip)
	for i := len(next) - 1; i >= 0; i-- {
		next[i]++
		if next[i] != 0 {
			break
		}
	}
	return next
}

func compareIP(a, b net.IP) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}
