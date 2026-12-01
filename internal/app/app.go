// Package app 是乾坤圈的命令行入口与子命令实现。
// 独立成包后，仓库根目录与 cmd/ 下的 main 都能复用同一套逻辑。
package app

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"QianKunQuan/internal/appdir"
	"QianKunQuan/internal/appinfo"
	"QianKunQuan/internal/attackpath"
	"QianKunQuan/internal/cvedb"
	"QianKunQuan/internal/exploit"
	"QianKunQuan/internal/model"
	"QianKunQuan/internal/netutil"
	"QianKunQuan/internal/report"
	"QianKunQuan/internal/scanner"
	"QianKunQuan/internal/target"
	"QianKunQuan/internal/ui"
	"QianKunQuan/internal/utils"
	"QianKunQuan/pkg/cli"
)

var (
	// Version 由 -ldflags "-X QianKunQuan/internal/app.Version=..." 注入
	Version = "2.0.0-redteam"
	// CommitHash 由 CI 注入
	CommitHash = ""
	// BuildTime 由 CI 注入
	BuildTime = ""
)

// Run 执行命令行入口，返回进程退出码。
func Run() int {
	parser := cli.NewParser()

	parser.Register("scan", "端口扫描与服务识别", handleScan)
	parser.Register("web", "Web应用侦察", handleWeb)
	parser.Register("subdomain", "子域名枚举", handleSubdomain)
	parser.Register("full", "全量侦察", handleFull)
	parser.Register("vuln", "漏洞利用索引", handleVuln)
	parser.Register("attack", "攻击路径推荐", handleAttack)
	parser.Register("report", "红队报告生成", handleReport)
	parser.Register("update", "更新漏洞数据库", handleUpdate)
	parser.Register("env", "显示运行环境与数据目录", handleEnv)

	parser.SetVersionInfo(versionDetails)

	if err := parser.Parse(); err != nil {
		return 1
	}
	return 0
}

func handleScan(args []string) error {
	parser := cli.NewParser()
	opt, err := parser.ParseScanArgs(args)
	if err != nil {
		return err
	}

	logger := utils.NewLogger("scan")
	logger.Info("启动端口扫描: %s", opt.Target)

	dbPath, dataDir, dataSource := appdir.ResolveDBPath(opt.DataDir)
	if opt.Verbose {
		logger.Info("数据目录: %s (来源: %s)", dataDir, dataSource)
	}

	if opt.UpdateDB {
		logger.Info("更新CVE数据库...")
		if err := updateCVEDatabase(opt.DataDir); err != nil {
			logger.Warn("更新CVE数据库失败: %v", err)
		}
	}

	hosts, err := target.Expand(opt.Target, opt.MaxHosts)
	if err != nil {
		logger.Error("目标解析失败: %v", err)
		return err
	}
	if len(hosts) > 1 {
		logger.Info("目标已展开为 %d 个主机", len(hosts))
	}

	ports, err := parsePorts(opt.PortRange, opt.Threads, opt.Verbose)
	if err != nil {
		logger.Error("解析端口范围失败: %v", err)
		return err
	}

	cveDB, err := cvedb.NewCVEDatabase(dbPath)
	if err != nil {
		logger.Warn("初始化CVE数据库失败 (%s): %v (继续扫描，跳过CVE检测)", dbPath, err)
	}
	if cveDB != nil {
		defer cveDB.Close()
	}

	progress := newScanProgress(opt)
	if progress != nil {
		defer progress.Done()
	}

	results := make([]model.ScanResult, 0, len(hosts))
	for idx, host := range hosts {
		label := host
		if len(hosts) > 1 {
			label = fmt.Sprintf("%s [%d/%d]", host, idx+1, len(hosts))
			if progress == nil {
				logger.Info("[%d/%d] 扫描 %s", idx+1, len(hosts), host)
			}
		}
		result, err := scanOneTarget(host, ports, opt, cveDB, logger, progress, label)
		if err != nil {
			logger.Warn("扫描 %s 失败: %v", host, err)
			continue
		}
		results = append(results, result)
	}

	if len(results) == 0 {
		return fmt.Errorf("所有目标扫描均失败")
	}

	formatter := cli.NewOutputFormatter(opt.OutputFormat, Version)
	formatter.SetScanMeta(cli.ScanMeta{
		PortRange: opt.PortRange,
		Threads:   opt.Threads,
		Timeout:   opt.Timeout,
		Mode:      opt.Mode,
	})
	if err := formatter.PrintResults(results, opt.OutputFile); err != nil {
		logger.Error("输出结果失败: %v", err)
		return err
	}

	if opt.OutputFile != "" {
		logger.Info("结果已保存到: %s", opt.OutputFile)
	}

	return nil
}

// scanOneTarget 完成单台主机的端口扫描与 CVE 匹配。
func scanOneTarget(host string, ports []int, opt *model.ScanOptions, cveDB *cvedb.CVEDatabase, logger *utils.Logger, progress *ui.Progress, label string) (model.ScanResult, error) {
	targetHost := extractHostname(host)

	// 域名解析：系统解析失败时改用 resolv.conf 备用解析（Termux/Android 必需），
	// 并用解析到的 IP 扫描，避免 dial 阶段再次依赖系统解析。
	scanAddr := targetHost
	var ips []string
	lookup, lookupErr := netutil.LookupHost(targetHost)
	switch {
	case lookupErr == nil && len(lookup.IPs) > 0:
		ips = lookup.IPs
		if lookup.Source != "system" {
			scanAddr = ips[0]
			logger.Warn("系统 DNS 解析失败，已改用 %s 解析: %s -> %s", lookup.Source, targetHost, scanAddr)
		}
	default:
		logger.Warn("DNS 解析失败 (%s): %v；可设置 $PREFIX/etc/resolv.conf 或改用 IP 目标", targetHost, lookupErr)
	}

	if opt.Verbose {
		logger.Info("扫描目标: %s", targetHost)
		if len(ips) > 0 {
			logger.Info("解析IP: %s", strings.Join(ips, ", "))
		}
		logger.Info("端口范围: %s, 超时: %ds, 线程: %d", opt.PortRange, opt.Timeout, opt.Threads)
		logger.Info("开始扫描 %d 个端口...", len(ports))
	}

	portScanner := scanner.NewPortScanner(opt.Timeout, opt.Threads, opt.Verbose)

	if progress != nil {
		progress.Start(label, len(ports))
		defer progress.Done()
	}

	startTime := time.Now()
	resultsChan := portScanner.ConcurrentScan(scanAddr, ports)

	var allResults []model.PortResult
	var openPorts, filteredPorts, closedPorts int

	for result := range resultsChan {
		allResults = append(allResults, result)

		switch result.State {
		case "open":
			openPorts++
			if opt.Verbose {
				serviceName := result.Service.Name
				if serviceName == "" {
					serviceName = "未知"
				}
				logger.Info("[+] 发现开放端口: %d (%s)", result.Port, serviceName)
			}
		case "filtered":
			filteredPorts++
			if opt.Verbose {
				logger.Info("[!] 发现过滤端口: %d (可能被防火墙阻止)", result.Port)
			}
		case "closed":
			closedPorts++
		}

		if progress != nil {
			progress.Tick(openPorts)
		}
	}

	if progress != nil {
		progress.Done()
	}

	if opt.Verbose {
		logger.Info("扫描完成，发现 %d 个开放端口, %d 个过滤端口, %d 个关闭端口",
			openPorts, filteredPorts, closedPorts)
	}

	scanResults := make([]model.PortResult, 0, len(allResults))
	for i := range allResults {
		if allResults[i].State != "open" && allResults[i].State != "filtered" {
			continue
		}
		allResults[i].RiskLevel = "低"

		if allResults[i].State == "open" && cveDB != nil {
			cves, err := cveDB.LookupCVEs(allResults[i].Service)
			if err == nil && len(cves) > 0 {
				allResults[i].CVEs = cves
				allResults[i].RiskLevel = calculateRiskLevel(cves)

				if opt.Verbose {
					logger.Info("端口 %d 发现 %d 个CVE漏洞，风险等级: %s",
						allResults[i].Port, len(cves), allResults[i].RiskLevel)
				}
			}
		}

		scanResults = append(scanResults, allResults[i])
	}

	sort.Slice(scanResults, func(i, j int) bool {
		return scanResults[i].Port < scanResults[j].Port
	})

	hostStatus := "在线"
	if len(ips) > 0 {
		hostStatus = "在线 (" + ips[0] + ")"
	}

	return model.ScanResult{
		Target:         targetHost,
		OriginalTarget: opt.Target,
		HostStatus:     hostStatus,
		ScanTime:       time.Since(startTime).String(),
		Ports:          scanResults,
		ScannedPorts:   len(ports),
		OpenPorts:      openPorts,
		FilteredPorts:  filteredPorts,
		ClosedPorts:    closedPorts,
	}, nil
}

func handleWeb(args []string) error {
	parser := cli.NewParser()
	opt, err := parser.ParseWebArgs(args)
	if err != nil {
		return err
	}

	logger := utils.NewLogger("web")
	logger.Info("启动Web侦察: %s", opt.URL)

	webScanner := scanner.NewWebScanner(opt.URL, opt.Threads, opt.Timeout, opt.Verbose,
		opt.Proxy, opt.UserAgent, opt.Cookie)

	result := webScanner.Scan()

	if opt.OutputFormat == "json" {
		jsonData, _ := json.MarshalIndent(result, "", "  ")
		if opt.OutputFile != "" {
			os.WriteFile(opt.OutputFile, jsonData, 0644)
			logger.Info("结果已保存到: %s", opt.OutputFile)
		} else {
			fmt.Println(string(jsonData))
		}
	} else {
		output := webScanner.PrintResult(result)
		if opt.OutputFile != "" {
			os.WriteFile(opt.OutputFile, []byte(output), 0644)
			logger.Info("结果已保存到: %s", opt.OutputFile)
		} else {
			fmt.Print(output)
		}
	}

	return nil
}

func handleSubdomain(args []string) error {
	parser := cli.NewParser()
	opt, err := parser.ParseSubdomainArgs(args)
	if err != nil {
		return err
	}

	logger := utils.NewLogger("subdomain")
	logger.Info("启动子域名枚举: %s", opt.Domain)

	var customWordlist []string
	if opt.Wordlist != "" {
		data, err := os.ReadFile(opt.Wordlist)
		if err != nil {
			logger.Error("读取字典文件失败: %v", err)
			return err
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				customWordlist = append(customWordlist, line)
			}
		}
	}

	subScanner := scanner.NewSubdomainScanner(opt.Domain, opt.Threads, opt.DNSEnum, opt.HTTPCheck, opt.Verbose)
	results := subScanner.Scan(customWordlist)

	if opt.OutputFormat == "json" {
		jsonData, _ := json.MarshalIndent(results, "", "  ")
		if opt.OutputFile != "" {
			os.WriteFile(opt.OutputFile, jsonData, 0644)
			logger.Info("结果已保存到: %s", opt.OutputFile)
		} else {
			fmt.Println(string(jsonData))
		}
	} else {
		output := subScanner.PrintResult(results)
		if opt.OutputFile != "" {
			os.WriteFile(opt.OutputFile, []byte(output), 0644)
			logger.Info("结果已保存到: %s", opt.OutputFile)
		} else {
			fmt.Print(output)
		}
	}

	return nil
}

func handleFull(args []string) error {
	parser := cli.NewParser()
	opt, err := parser.ParseFullArgs(args)
	if err != nil {
		return err
	}

	logger := utils.NewLogger("full")
	logger.Info("[启动] 全量红队侦察: %s", opt.Target)

	hosts, err := target.Expand(opt.Target, opt.MaxHosts)
	if err != nil {
		logger.Error("目标解析失败: %v", err)
		return err
	}
	if len(hosts) > 1 && opt.OutputFile != "" {
		return fmt.Errorf("-o 只能用于单个目标；多目标时报告会按主机名自动命名")
	}
	if len(hosts) > 1 {
		logger.Info("目标已展开为 %d 个主机", len(hosts))
	}

	generated := 0
	for idx, host := range hosts {
		if len(hosts) > 1 {
			logger.Info("[%d/%d] 全量侦察 %s", idx+1, len(hosts), host)
		}
		outputFile, err := fullScanTarget(host, opt, logger)
		if err != nil {
			logger.Warn("%s 全量侦察失败: %v", host, err)
			continue
		}
		logger.Info("[完成] 报告已生成: %s", outputFile)
		generated++
	}

	if generated == 0 {
		return fmt.Errorf("所有目标全量侦察均失败")
	}
	if len(hosts) > 1 {
		logger.Info("[完成] 共生成 %d 份报告", generated)
	}

	return nil
}

// fullScanTarget 对单台主机执行全量侦察并生成报告，返回报告路径。
func fullScanTarget(host string, opt *cli.FullScanOptions, logger *utils.Logger) (string, error) {
	var portScanResult *model.ScanResult
	var webScanResult *model.WebScanResult
	var attackPaths []model.AttackPath

	targetHost := extractHostname(host)
	dbPath, _, dataSource := appdir.ResolveDBPath(opt.DataDir)
	if opt.Verbose {
		logger.Info("数据目录来源: %s", dataSource)
	}

	if opt.Subdomain && isDomain(targetHost) {
		logger.Info("\n=== 阶段1: 子域名枚举 ===")
		subScanner := scanner.NewSubdomainScanner(targetHost, opt.Threads, true, true, opt.Verbose)
		subResults := subScanner.Scan(nil)
		logger.Info("发现 %d 个子域名", len(subResults))

		if len(subResults) > 0 {
			logger.Info("对发现的子域名进行端口扫描...")
		}
	}

	if opt.PortScan {
		logger.Info("\n=== 阶段2: 端口扫描 ===")
		ports, err := parsePorts(opt.PortRange, opt.Threads, opt.Verbose)
		if err != nil {
			logger.Error("解析端口范围失败: %v", err)
		} else {
			cveDB, _ := cvedb.NewCVEDatabase(dbPath)
			if cveDB != nil {
				defer cveDB.Close()
			}

			scanAddr := targetHost
			if lookup, err := netutil.LookupHost(targetHost); err == nil && len(lookup.IPs) > 0 && lookup.Source != "system" {
				scanAddr = lookup.IPs[0]
				logger.Warn("系统 DNS 解析失败，端口扫描改用 %s -> %s", lookup.Source, scanAddr)
			}

			portScanner := scanner.NewPortScanner(opt.Timeout, opt.Threads, opt.Verbose)
			fullProgress := newProgress(opt.Verbose)
			if fullProgress != nil {
				fullProgress.Start(targetHost, len(ports))
			}
			startTime := time.Now()
			resultsChan := portScanner.ConcurrentScan(scanAddr, ports)

			var scanResults []model.PortResult
			openCount, filteredCount := 0, 0
			for result := range resultsChan {
				if result.State == "open" || result.State == "filtered" {
					result.RiskLevel = "低"
					if result.State == "open" {
						openCount++
					} else {
						filteredCount++
					}
					if result.State == "open" && cveDB != nil {
						cves, err := cveDB.LookupCVEs(result.Service)
						if err == nil && len(cves) > 0 {
							result.CVEs = cves
							result.RiskLevel = calculateRiskLevel(cves)
						}
					}
					scanResults = append(scanResults, result)
				}
				if fullProgress != nil {
					fullProgress.Tick(openCount)
				}
			}

			if fullProgress != nil {
				fullProgress.Done()
			}

			sort.Slice(scanResults, func(i, j int) bool {
				return scanResults[i].Port < scanResults[j].Port
			})

			portScanResult = &model.ScanResult{
				Target:        targetHost,
				HostStatus:    "在线",
				ScanTime:      time.Since(startTime).String(),
				Ports:         scanResults,
				ScannedPorts:  len(ports),
				OpenPorts:     openCount,
				FilteredPorts: filteredCount,
				ClosedPorts:   len(ports) - openCount - filteredCount,
			}
			logger.Info("端口扫描完成，发现 %d 个开放/过滤端口", len(scanResults))
		}
	}

	if opt.WebScan {
		logger.Info("\n=== 阶段3: Web应用侦察 ===")
		webURL := "http://" + targetHost
		for _, p := range []int{80, 443, 8080, 8443} {
			if portScanResult != nil {
				found := false
				for _, pr := range portScanResult.Ports {
					if pr.Port == p && pr.State == "open" {
						found = true
						break
					}
				}
				if !found {
					continue
				}
			}
			if p == 443 || p == 8443 {
				webURL = "https://" + targetHost
			}
			break
		}

		webScanner := scanner.NewWebScanner(webURL, 50, 5, opt.Verbose, "", "", "")
		webScanResult = webScanner.Scan()
		logger.Info("Web侦察完成")
	}

	if opt.AttackPath {
		logger.Info("\n=== 阶段4: 攻击路径分析 ===")
		gen := attackpath.NewAttackPathGenerator()
		if portScanResult != nil {
			attackPaths = append(attackPaths, gen.GenerateFromPortScan(portScanResult)...)
		}
		if webScanResult != nil {
			attackPaths = append(attackPaths, gen.GenerateFromWebScan(webScanResult)...)
		}
		logger.Info("生成 %d 条攻击路径建议", len(attackPaths))
	}

	if opt.VulnIndex && portScanResult != nil {
		logger.Info("\n=== 阶段5: 漏洞利用索引 ===")
		vi := exploit.NewVulnIndex()
		exploits := vi.QueryByPortResults(portScanResult.Ports)
		if len(exploits) > 0 {
			output := vi.FormatExploitList(exploits, true, true)
			fmt.Print(output)
		}
	}

	logger.Info("\n=== 生成报告 ===")
	reportGen := report.NewReportGenerator("红队评估报告", "", "乾坤圈红队")
	redTeamReport := reportGen.BuildReport(targetHost, portScanResult, webScanResult, attackPaths)

	outputFile := opt.OutputFile
	if outputFile == "" {
		outputFile = "redteam_report_" + strings.ReplaceAll(targetHost, ".", "_") + ".html"
	}

	if err := reportGen.SaveReport(redTeamReport, outputFile, opt.OutputFormat); err != nil {
		logger.Error("保存报告失败: %v", err)
		return "", err
	}

	logger.Info("总体风险等级: %s", redTeamReport.OverallRisk)
	logger.Info("开放端口: %d | 漏洞: %d | 攻击路径: %d",
		redTeamReport.Summary.OpenPorts, redTeamReport.Summary.VulnCount, redTeamReport.Summary.AttackPaths)

	return outputFile, nil
}

func handleVuln(args []string) error {
	parser := cli.NewParser()
	opt, err := parser.ParseVulnArgs(args)
	if err != nil {
		return err
	}

	logger := utils.NewLogger("vuln")
	vi := exploit.NewVulnIndex()

	var exploits []model.ExploitRef

	if opt.Service != "" {
		logger.Info("按服务查询: %s", opt.Service)
		exploits = vi.QueryByService(opt.Service)
	} else if opt.CVE != "" {
		logger.Info("按CVE查询: %s", opt.CVE)
		exploits = vi.QueryByCVE(opt.CVE)
	} else if opt.CNVD != "" {
		logger.Info("按CNVD查询: %s", opt.CNVD)
		exploits = vi.QueryByCNVD(opt.CNVD)
	} else if opt.CMS != "" {
		logger.Info("按CMS查询: %s", opt.CMS)
		exploits = vi.QueryByCMS(opt.CMS)
	}

	output := vi.FormatExploitList(exploits, opt.ShowPOC, opt.ShowEXP)

	if opt.OutputFile != "" {
		os.WriteFile(opt.OutputFile, []byte(output), 0644)
		logger.Info("结果已保存到: %s", opt.OutputFile)
	} else {
		fmt.Print(output)
	}

	return nil
}

func handleAttack(args []string) error {
	parser := cli.NewParser()
	opt, err := parser.ParseAttackArgs(args)
	if err != nil {
		return err
	}

	logger := utils.NewLogger("attack")
	gen := attackpath.NewAttackPathGenerator()

	var attackPaths []model.AttackPath

	if opt.InputFile != "" {
		logger.Info("从文件加载扫描结果: %s", opt.InputFile)
		data, err := os.ReadFile(opt.InputFile)
		if err != nil {
			logger.Error("读取文件失败: %v", err)
			return err
		}

		var scanResult model.ScanResult
		if err := json.Unmarshal(data, &scanResult); err == nil {
			attackPaths = gen.GenerateFromPortScan(&scanResult)
		} else {
			logger.Error("解析扫描结果失败: %v", err)
			return err
		}
	} else {
		hosts, err := target.Expand(opt.Target, opt.MaxHosts)
		if err != nil {
			logger.Error("目标解析失败: %v", err)
			return err
		}

		ports, _ := parsePorts("top100", 200, opt.Verbose)
		for idx, host := range hosts {
			if len(hosts) > 1 {
				logger.Info("[%d/%d] 快速扫描 %s", idx+1, len(hosts), host)
			} else {
				logger.Info("对目标进行快速扫描: %s", host)
			}

			scanResult, err := quickScanForAttack(host, ports, opt.Verbose, logger)
			if err != nil {
				logger.Warn("%s 扫描失败: %v", host, err)
				continue
			}
			attackPaths = append(attackPaths, gen.GenerateFromPortScan(scanResult)...)
		}

		if len(attackPaths) == 0 {
			logger.Warn("未在目标上发现可用于攻击路径分析的服务")
		}
	}

	if opt.Phase != "all" {
		var filtered []model.AttackPath
		phaseMap := map[string]string{
			"recon":   "侦察",
			"initial": "初始访问",
			"lateral": "横向移动",
			"exec":    "执行",
			"privesc": "权限提升",
		}
		targetPhase, ok := phaseMap[opt.Phase]
		if ok {
			for _, ap := range attackPaths {
				if ap.Phase == targetPhase {
					filtered = append(filtered, ap)
				}
			}
			attackPaths = filtered
		}
	}

	output := gen.FormatAttackPaths(attackPaths)

	if opt.OutputFile != "" {
		os.WriteFile(opt.OutputFile, []byte(output), 0644)
		logger.Info("结果已保存到: %s", opt.OutputFile)
	} else {
		fmt.Print(output)
	}

	return nil
}

// quickScanForAttack 对单台主机做一次快速端口扫描（Top100），供 attack 使用。
func quickScanForAttack(host string, ports []int, verbose bool, logger *utils.Logger) (*model.ScanResult, error) {
	targetHost := extractHostname(host)
	scanAddr := targetHost
	if lookup, err := netutil.LookupHost(targetHost); err == nil && len(lookup.IPs) > 0 && lookup.Source != "system" {
		scanAddr = lookup.IPs[0]
		logger.Warn("系统 DNS 解析失败，扫描改用 %s -> %s", lookup.Source, scanAddr)
	}

	portScanner := scanner.NewPortScanner(3, 200, verbose)
	resultsChan := portScanner.ConcurrentScan(scanAddr, ports)

	var scanResults []model.PortResult
	for result := range resultsChan {
		if result.State == "open" || result.State == "filtered" {
			scanResults = append(scanResults, result)
		}
	}

	return &model.ScanResult{
		Target:     targetHost,
		HostStatus: "在线",
		Ports:      scanResults,
	}, nil
}

func handleReport(args []string) error {
	parser := cli.NewParser()
	opt, err := parser.ParseReportArgs(args)
	if err != nil {
		return err
	}

	logger := utils.NewLogger("report")

	var portScanResult *model.ScanResult
	var webScanResult *model.WebScanResult
	var attackPaths []model.AttackPath

	if opt.InputFile != "" {
		logger.Info("从文件加载扫描结果: %s", opt.InputFile)
		data, err := os.ReadFile(opt.InputFile)
		if err != nil {
			logger.Error("读取文件失败: %v", err)
			return err
		}

		var scanResult model.ScanResult
		if err := json.Unmarshal(data, &scanResult); err == nil {
			portScanResult = &scanResult
		}
	} else if opt.FullScan {
		hosts, err := target.Expand(opt.Target, opt.MaxHosts)
		if err != nil {
			logger.Error("目标解析失败: %v", err)
			return err
		}
		// 多目标时必须让报告按主机自动命名，避免相互覆盖
		if len(hosts) > 1 && opt.OutputFile != "redteam_report.html" {
			return fmt.Errorf("-o 只能用于单个目标；多目标时报告会按主机名自动命名")
		}

		generated := 0
		for idx, host := range hosts {
			if len(hosts) > 1 {
				logger.Info("[%d/%d] 全量扫描 %s", idx+1, len(hosts), host)
			} else {
				logger.Info("执行全量扫描: %s", host)
			}

			outputFile, reportTarget, overallRisk, err := reportFromFullScan(host, opt, len(hosts) == 1, logger)
			if err != nil {
				logger.Warn("%s 报告生成失败: %v", host, err)
				continue
			}
			logger.Info("[完成] 报告已生成: %s (目标: %s, 风险: %s)", outputFile, reportTarget, overallRisk)
			generated++
		}

		if generated == 0 {
			return fmt.Errorf("所有目标的报告均生成失败")
		}
		if len(hosts) > 1 {
			logger.Info("[完成] 共生成 %d 份报告", generated)
		}
		return nil
	} else {
		logger.Error("请指定输入文件 (-i) 或使用 --full 执行全量扫描")
		return fmt.Errorf("缺少扫描数据")
	}

	reportTarget := opt.Target
	if reportTarget == "" && portScanResult != nil {
		reportTarget = portScanResult.Target
	}

	reportGen := report.NewReportGenerator(opt.Title, opt.Company, opt.Assessor)
	redTeamReport := reportGen.BuildReport(reportTarget, portScanResult, webScanResult, attackPaths)

	if err := reportGen.SaveReport(redTeamReport, opt.OutputFile, opt.OutputFormat); err != nil {
		logger.Error("保存报告失败: %v", err)
		return err
	}

	logger.Info("[完成] 报告已生成: %s", opt.OutputFile)
	logger.Info("总体风险等级: %s", redTeamReport.OverallRisk)

	return nil
}

// reportFromFullScan 对单台主机执行扫描并生成报告，返回报告路径、目标与风险等级。
func reportFromFullScan(host string, opt *cli.ReportOptions, singleTarget bool, logger *utils.Logger) (string, string, string, error) {
	targetHost := extractHostname(host)
	scanAddr := targetHost
	if lookup, err := netutil.LookupHost(targetHost); err == nil && len(lookup.IPs) > 0 && lookup.Source != "system" {
		scanAddr = lookup.IPs[0]
		logger.Warn("系统 DNS 解析失败，扫描改用 %s -> %s", lookup.Source, scanAddr)
	}

	portScanner := scanner.NewPortScanner(3, 300, opt.Verbose)
	ports, _ := parsePorts("top1000", 300, opt.Verbose)
	resultsChan := portScanner.ConcurrentScan(scanAddr, ports)

	var scanResults []model.PortResult
	for result := range resultsChan {
		if result.State == "open" || result.State == "filtered" {
			scanResults = append(scanResults, result)
		}
	}

	portScanResult := &model.ScanResult{
		Target:     targetHost,
		HostStatus: "在线",
		Ports:      scanResults,
	}

	webScanner := scanner.NewWebScanner("http://"+targetHost, 50, 5, opt.Verbose, "", "", "")
	webScanResult := webScanner.Scan()

	gen := attackpath.NewAttackPathGenerator()
	attackPaths := gen.GenerateFromPortScan(portScanResult)
	if webScanResult != nil {
		attackPaths = append(attackPaths, gen.GenerateFromWebScan(webScanResult)...)
	}

	outputFile := opt.OutputFile
	if !singleTarget || outputFile == "" {
		outputFile = "redteam_report_" + strings.ReplaceAll(targetHost, ".", "_") + ".html"
	}

	reportGen := report.NewReportGenerator(opt.Title, opt.Company, opt.Assessor)
	redTeamReport := reportGen.BuildReport(targetHost, portScanResult, webScanResult, attackPaths)

	if err := reportGen.SaveReport(redTeamReport, outputFile, opt.OutputFormat); err != nil {
		return "", targetHost, "", err
	}

	return outputFile, targetHost, redTeamReport.OverallRisk, nil
}

func handleUpdate(args []string) error {
	parser := cli.NewParser()
	opt, err := parser.ParseUpdateArgs(args)
	if err != nil {
		return err
	}

	logger := utils.NewLogger("update")
	logger.Info("开始更新漏洞数据库...")

	if err := updateCVEDatabase(opt.DataDir); err != nil {
		logger.Error("更新CVE数据库失败: %v", err)
	} else {
		logger.Info("CVE数据库更新完成")
	}

	if opt.CMS {
		logger.Info("CMS指纹库已是最新（内置）")
	}
	if opt.Exploit {
		logger.Info("漏洞利用索引已是最新（内置）")
	}

	logger.Info("[完成] 所有数据库更新完成")
	return nil
}

// versionDetails 渲染版本与构建信息（--version / version）。
func versionDetails() string {
	info := appinfo.Collect(appinfo.BuildInfo{
		Version:   Version,
		Commit:    CommitHash,
		BuildTime: BuildTime,
	}, "")

	commit := info.Commit
	if commit == "" {
		commit = "unknown"
	}
	buildTime := info.BuildTime
	if buildTime == "" {
		buildTime = "unknown"
	}

	return fmt.Sprintf(`版本: %s
构建提交: %s
构建时间: %s
Go 版本: %s
平台: %s/%s
Termux: %v
数据目录: %s (来源: %s)`,
		info.Version, commit, buildTime, info.GoVersion,
		info.OS, info.Arch, info.Termux, info.DataDir, info.DataDirSource)
}

// newScanProgress 按输出格式/是否 TTY/详细模式决定是否启用实时进度行。
func newScanProgress(opt *model.ScanOptions) *ui.Progress {
	format := strings.ToLower(strings.TrimSpace(opt.OutputFormat))
	if format != "" && format != "text" {
		return nil
	}
	if opt.OutputFile != "" {
		return nil
	}
	return newProgress(opt.Verbose)
}

// newProgress 创建一个终端进度行；非 TTY 或详细模式返回 nil（不输出）。
// QKQ_PROGRESS=always/never 可强制开关。
func newProgress(verbose bool) *ui.Progress {
	if verbose {
		return nil
	}
	enabled := ui.IsTerminal(os.Stdout)
	switch strings.ToLower(strings.TrimSpace(os.Getenv("QKQ_PROGRESS"))) {
	case "always", "1", "true", "yes", "on":
		enabled = true
	case "never", "0", "false", "no", "off":
		enabled = false
	}
	if !enabled {
		return nil
	}
	return ui.NewProgress(os.Stdout, ui.DetectWidth(), true)
}

// handleEnv 输出运行环境信息，方便 Termux/手机端排障。
func handleEnv(args []string) error {
	parser := cli.NewParser()
	opt, err := parser.ParseEnvArgs(args)
	if err != nil {
		return err
	}

	info := appinfo.Collect(appinfo.BuildInfo{
		Version:   Version,
		Commit:    CommitHash,
		BuildTime: BuildTime,
	}, opt.DataDir)

	if strings.ToLower(opt.OutputFormat) == "json" {
		data, err := json.MarshalIndent(info, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(data))
		return nil
	}

	fmt.Printf("版本: %s\n", info.Version)
	if info.Commit != "" {
		fmt.Printf("构建提交: %s\n", info.Commit)
	}
	if info.BuildTime != "" {
		fmt.Printf("构建时间: %s\n", info.BuildTime)
	}
	fmt.Printf("Go 版本: %s\n", info.GoVersion)
	fmt.Printf("平台: %s/%s\n", info.OS, info.Arch)
	fmt.Printf("Termux: %v\n", info.Termux)
	fmt.Printf("数据目录: %s (来源: %s)\n", info.DataDir, info.DataDirSource)
	if info.ResolvConf != "" {
		fmt.Printf("DNS 配置: %s (%d 个 nameserver)\n", info.ResolvConf, info.ResolvConfServers)
	} else {
		fmt.Printf("DNS 配置: 未找到 resolv.conf（可用 QIANXUNQUAN_RESOLV_CONF 指定）\n")
	}
	fmt.Printf("数据库: %s\n", info.DatabasePath)
	if info.DatabaseExists {
		fmt.Printf("数据库大小: %d 字节\n", info.DatabaseSize)
	} else {
		fmt.Printf("数据库状态: 尚未初始化（首次运行时会自动创建）\n")
	}
	return nil
}

func extractHostname(target string) string {
	if strings.Contains(target, "://") {
		parsedURL, err := url.Parse(target)
		if err == nil && parsedURL.Host != "" {
			hostname := parsedURL.Hostname()
			if hostname != "" {
				return hostname
			}
		}
	}

	if idx := strings.Index(target, "/"); idx != -1 {
		return target[:idx]
	}

	return target
}

func isDomain(target string) bool {
	if net.ParseIP(target) != nil {
		return false
	}
	return strings.Contains(target, ".")
}

func parsePorts(portRange string, threads int, verbose bool) ([]int, error) {
	portScanner := scanner.NewPortScanner(3, threads, verbose)
	return portScanner.ParsePortRange(portRange)
}

func updateCVEDatabase(dataDirFlag string) error {
	logger := utils.NewLogger("cve-updater")

	dbPath, dataDir, source := appdir.ResolveDBPath(dataDirFlag)
	logger.Info("数据目录: %s (来源: %s)", dataDir, source)
	logger.Info("数据库文件: %s", dbPath)

	cveDB, err := cvedb.NewCVEDatabase(dbPath)
	if err != nil {
		return err
	}
	defer cveDB.Close()

	logger.Info("使用NVD API获取CVE数据...")
	apiClient := cvedb.NewCVEAPIClient()

	cves, err := apiClient.FetchCVEsByYearRange(2025, 2026)
	if err != nil {
		logger.Error("API获取CVE数据失败: %v", err)
		logger.Info("尝试使用批量更新器作为备选方案...")

		bulkUpdater := cvedb.NewBulkCVEUpdater()
		bulkUpdater.SetLocalDir(filepath.Join(dataDir, "nvd_feeds"))
		if err := bulkUpdater.UpdateFrom2025ToCurrent(cveDB); err != nil {
			return fmt.Errorf("所有CVE数据更新方法都失败")
		}

		logger.Info("批量更新器成功更新CVE数据")
		return nil
	}

	logger.Info("成功获取 %d 个CVE，正在保存到数据库...", len(cves))
	successCount, err := apiClient.SaveCVEsToDatabase(cveDB, cves)
	if err != nil {
		logger.Warn("部分CVE保存失败: %v", err)
	}

	logger.Info("CVE数据更新完成: %d 个CVE成功保存", successCount)

	logger.Info("补充获取历史CVE数据...")
	bulkUpdater := cvedb.NewBulkCVEUpdater()
	bulkUpdater.SetLocalDir(filepath.Join(dataDir, "nvd_feeds"))
	if err := bulkUpdater.UpdateFrom2025ToCurrent(cveDB); err != nil {
		logger.Warn("补充历史数据失败: %v", err)
	}

	return nil
}

func calculateRiskLevel(cves []model.CVEDetail) string {
	if len(cves) == 0 {
		return "低"
	}

	maxScore := 0.0
	for _, cve := range cves {
		if cve.Score > maxScore {
			maxScore = cve.Score
		}
	}

	switch {
	case maxScore >= 9.0:
		return "严重"
	case maxScore >= 7.0:
		return "高"
	case maxScore >= 4.0:
		return "中"
	default:
		return "低"
	}
}
