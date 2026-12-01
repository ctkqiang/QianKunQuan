// Package netutil 提供带备用 DNS 解析的主机名解析能力。
//
// Android/Termux 上没有 /etc/resolv.conf，而 Go 在 GOOS=android 下默认
// 依赖 cgo 解析器；CGO_ENABLED=0 的二进制会退回到纯 Go 解析器去读
// /etc/resolv.conf，于是域名解析失败。这里在系统解析失败后，会再尝试
// $PREFIX/etc/resolv.conf（Termux 的 Go 工具链就用它）与显式指定的文件。
package netutil

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

// EnvResolvConf 允许显式指定 resolv.conf 路径（测试与特殊环境用）。
const EnvResolvConf = "QIANXUNQUAN_RESOLV_CONF"

// resolvTimeout 是备用解析的总超时。
const resolvTimeout = 8 * time.Second

// LookupResult 描述解析结果与来源。
type LookupResult struct {
	IPs    []string
	Source string // "system" 或 resolv.conf 路径
}

// LookupHost 先走系统解析，失败后再用 resolv.conf 中的 DNS 重试。
func LookupHost(host string) (LookupResult, error) {
	if ips, err := net.LookupHost(host); err == nil && len(ips) > 0 {
		return LookupResult{IPs: ips, Source: "system"}, nil
	}

	servers, path := resolvServers()
	if len(servers) == 0 {
		return LookupResult{}, fmt.Errorf("系统解析失败，且未找到可用的 resolv.conf")
	}

	ctx, cancel := context.WithTimeout(context.Background(), resolvTimeout)
	defer cancel()

	ips, err := resolverFor(servers).LookupHost(ctx, host)
	if err != nil {
		return LookupResult{}, fmt.Errorf("系统解析失败，使用 %s 解析仍失败: %w", path, err)
	}
	return LookupResult{IPs: ips, Source: path}, nil
}

// ResolvConfPath 返回实际会被使用的 resolv.conf 路径，找不到时返回空串。
func ResolvConfPath() string {
	_, path := resolvServers()
	return path
}

// ResolvConfServers 返回解析到的 DNS 服务器列表与文件路径。
func ResolvConfServers() ([]string, string) {
	return resolvServers()
}

// Candidates 返回 resolv.conf 候选路径（按优先级）。
func Candidates() []string {
	var paths []string
	if v := strings.TrimSpace(os.Getenv(EnvResolvConf)); v != "" {
		paths = append(paths, v)
	}
	if prefix := strings.TrimSpace(os.Getenv("PREFIX")); prefix != "" {
		paths = append(paths, prefix+"/etc/resolv.conf")
	}
	paths = append(paths, "/etc/resolv.conf")
	return paths
}

func resolvServers() ([]string, string) {
	for _, path := range Candidates() {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if servers := ParseResolvConf(data); len(servers) > 0 {
			return servers, path
		}
	}
	return nil, ""
}

// ParseResolvConf 从 resolv.conf 内容中提取 nameserver 地址。
func ParseResolvConf(data []byte) []string {
	var servers []string
	seen := make(map[string]struct{})

	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || strings.ToLower(fields[0]) != "nameserver" {
			continue
		}
		server := fields[1]
		if net.ParseIP(server) == nil {
			continue
		}
		if _, ok := seen[server]; ok {
			continue
		}
		seen[server] = struct{}{}
		servers = append(servers, server)
	}
	return servers
}

func resolverFor(servers []string) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			dialer := &net.Dialer{Timeout: 3 * time.Second}
			var lastErr error
			for _, server := range servers {
				conn, err := dialer.DialContext(ctx, "udp", net.JoinHostPort(server, "53"))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = fmt.Errorf("没有可用的 DNS 服务器")
			}
			return nil, lastErr
		},
	}
}
