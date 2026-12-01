package cli

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"QianKunQuan/internal/model"
	"QianKunQuan/internal/ui"
)

// ScanMeta 是渲染仪表盘所需的“本次扫描调用”信息（不进入 JSON 结果）。
type ScanMeta struct {
	PortRange string
	Threads   int
	Timeout   int
	Mode      string
	StartedAt time.Time
}

// SetScanMeta 注入扫描元信息，用于 text 仪表盘头部。
func (of *OutputFormatter) SetScanMeta(meta ScanMeta) {
	of.meta = meta
}

// renderOptions 控制单次渲染的上下文。
type renderOptions struct {
	Width      int
	Theme      *ui.Theme
	Version    string
	Meta       ScanMeta
	Index      int
	Total      int
	MultiStart bool
}

const dashIndent = "  "

type dashboard struct {
	width int
	theme *ui.Theme
	b     strings.Builder
}

func newDashboard(width int, theme *ui.Theme) *dashboard {
	return &dashboard{width: width, theme: theme}
}

func (d *dashboard) line(s string) {
	d.b.WriteString(strings.TrimRight(s, " "))
	d.b.WriteByte('\n')
}

func (d *dashboard) blank() {
	d.b.WriteByte('\n')
}

func (d *dashboard) rule() {
	d.line(dashIndent + d.theme.Dim(ui.Rule(d.width-4, '─')))
}

func (d *dashboard) String() string {
	return d.b.String()
}

// renderDashboard 渲染单个目标的扫描仪表盘。
func renderDashboard(result model.ScanResult, opt renderOptions) string {
	d := newDashboard(opt.Width, opt.Theme)
	d.header(result, opt)
	d.blank()
	d.metaGrid(result, opt.Meta)
	d.blank()
	d.summary(result)
	d.blank()

	open, filtered := splitPorts(result.Ports)

	if len(open) > 0 {
		d.portSections(open)
	} else {
		d.line(dashIndent + d.theme.Warn("◌ 未发现开放端口") + " " +
			d.theme.Dim("（目标可能离线、被防火墙拦截，或端口范围过窄）"))
		d.blank()
	}

	if len(filtered) > 0 {
		d.filteredSection(filtered)
	}

	d.footer(result, open, filtered)
	return d.String()
}

func (d *dashboard) header(result model.ScanResult, opt renderOptions) {
	title := dashIndent + d.theme.Accent("🪷 乾坤圈") + d.theme.Dim(" · 端口侦察")
	if opt.Total > 1 {
		title += d.theme.Dim(fmt.Sprintf(" · %d/%d", opt.Index, opt.Total))
	}
	right := d.theme.Dim(opt.Version)
	d.line(ui.Upline(title, right, d.width))
	d.rule()
}

func (d *dashboard) metaGrid(result model.ScanResult, meta ScanMeta) {
	half := (d.width - 6) / 2
	if half < 20 {
		half = 20
	}
	rest := d.width - 2 - half
	if rest < 20 {
		rest = 20
	}

	target := result.Target
	// 仅当原始目标是一个“单个”写法（URL/域名/IP）且与解析结果不同时展示映射关系，
	// 多目标(CIDR/逗号)表达式会让这行变得难读。
	if result.OriginalTarget != "" && result.OriginalTarget != result.Target &&
		!strings.ContainsAny(result.OriginalTarget, ",;/ ") {
		target = result.OriginalTarget + " → " + result.Target
	}
	portRange := meta.PortRange
	if portRange == "" {
		portRange = "custom"
	}
	scanned := result.ScannedPorts
	if scanned == 0 {
		scanned = len(result.Ports)
	}
	portValue := fmt.Sprintf("%s · %d 个", portRange, scanned)

	workers := "—"
	if meta.Threads > 0 {
		workers = fmt.Sprintf("%d 线程 · %ds 超时", meta.Threads, meta.Timeout)
	}

	d.line(dashIndent + d.field("目标", target, half) + d.field("耗时", prettyDuration(result.ScanTime), rest))
	d.line(dashIndent + d.field("端口", portValue, half) + d.field("并发", workers, rest))

	status := result.HostStatus
	if status == "" {
		status = "未知"
	}
	mode := meta.Mode
	if mode == "" {
		mode = "default"
	}
	d.line(dashIndent + d.field("状态", status, half) + d.field("模式", mode, rest))
}

// field 渲染 “标签  值” 的定宽字段，标签暗色、值加粗。
func (d *dashboard) field(label, value string, width int) string {
	labelWidth := ui.Width(label) + 2
	valueWidth := width - labelWidth
	if valueWidth < 4 {
		valueWidth = 4
	}
	return d.theme.Dim(label) + "  " + ui.PadRight(ui.Truncate(value, valueWidth), valueWidth)
}

func (d *dashboard) summary(result model.ScanResult) {
	open, filtered := splitPorts(result.Ports)
	openCount := result.OpenPorts
	if openCount == 0 && len(open) > 0 {
		openCount = len(open)
	}
	filteredCount := result.FilteredPorts
	if filteredCount == 0 && len(filtered) > 0 {
		filteredCount = len(filtered)
	}
	cveCount := countCVEs(result)
	risk := overallRisk(result)

	riskChip := d.theme.Dim("风险 ") + d.theme.SeverityBadge(risk, risk)
	counts := []string{
		d.chip("开放", strconv.Itoa(openCount), d.theme.OKBold),
		d.chip("过滤", strconv.Itoa(filteredCount), d.theme.WarnBold),
		d.chip("关闭", strconv.Itoa(result.ClosedPorts), d.theme.Dim),
	}

	cveChip := d.chip("漏洞", strconv.Itoa(cveCount), func(s string) string {
		if cveCount > 0 {
			return d.theme.BadBold(s)
		}
		return d.theme.Dim(s)
	})

	sep := d.theme.Dim("  ·  ")
	line1 := dashIndent + strings.Join(counts, sep)
	if ui.Width(line1+sep+riskChip) <= d.width {
		d.line(line1 + sep + cveChip + sep + riskChip)
	} else {
		d.line(line1)
		d.line(dashIndent + cveChip + sep + riskChip)
	}

	// 开放率进度条
	scanned := result.ScannedPorts
	if scanned <= 0 {
		scanned = openCount + filteredCount + result.ClosedPorts
	}
	if scanned > 0 {
		barWidth := d.width - 18
		if barWidth > 44 {
			barWidth = 44
		}
		if barWidth < 12 {
			barWidth = 12
		}
		pct := ui.Percent(openCount, scanned)
		bar := d.theme.OK(ui.Bar(openCount, scanned, barWidth))
		d.line(dashIndent + bar + "  " + d.theme.Bold(fmt.Sprintf("%d%%", pct)) +
			d.theme.Dim(" 开放率"))
	}
}

func (d *dashboard) chip(label, value string, style func(string) string) string {
	return d.theme.Dim(label+" ") + style(value)
}

func (d *dashboard) portSections(ports []model.PortResult) {
	d.line(dashIndent + d.theme.Accent("▎") + " " + d.theme.Bold("开放端口") +
		d.theme.Dim(fmt.Sprintf(" · %d", len(ports))))
	d.blank()

	groups := groupByCategory(ports)
	for _, group := range groups {
		d.line(dashIndent + "  " + d.theme.Cyan("◆ "+group.name) +
			d.theme.Dim(fmt.Sprintf(" (%d)", len(group.ports))))
		for _, port := range group.ports {
			d.portRow(port)
		}
		d.blank()
	}
}

func (d *dashboard) portRow(port model.PortResult) {
	portW, svcW, verW := d.columns()

	portText := fmt.Sprintf("%d/%s", port.Port, strings.ToLower(defaultString(port.Protocol, "tcp")))
	service := port.Service.Name
	if service == "" {
		service = getServiceNameByPort(port.Port)
	}
	if service == "" || service == "unknown" {
		service = "未知服务"
	}
	version := port.Service.Version
	if version == "" {
		version = "-"
	}

	row := dashIndent + "    " +
		d.theme.Bold(ui.PadLeft(portText, portW)) + "  " +
		ui.PadRight(ui.Truncate(service, svcW), svcW)
	if verW > 0 {
		row += "  " + d.theme.Dim(ui.PadRight(ui.Truncate(version, verW), verW))
	}

	if len(port.CVEs) > 0 {
		risk := port.RiskLevel
		if risk == "" {
			risk = riskLevelOf(port.CVEs)
		}
		row += "  " + d.theme.SeverityBadge(risk, risk)
	} else {
		row += "  " + d.theme.OK("●")
	}

	d.line(row)

	for i, cve := range sortedCVEs(port.CVEs, 3) {
		branch := "├─"
		if i == len(port.CVEs)-1 || i == 2 {
			branch = "└─"
		}
		prefix := dashIndent + "    " + ui.PadLeft("", portW) + "  " + d.theme.Dim(branch) + " "
		severity := severityLabel(cve.Score)
		sep := d.theme.Dim(" · ")
		line := prefix +
			d.theme.Bold(cve.CVEID) + sep +
			d.theme.Dim(fmt.Sprintf("CVSS %.1f", cve.Score)) + sep +
			d.theme.SeverityBadge(severity, severity) + sep +
			d.theme.Dim(ui.Truncate(cve.Summary, maxInt(0, d.width-ui.Width(dashIndent)-portW-34)))
		d.line(line)
	}
	if len(port.CVEs) > 3 {
		d.line(dashIndent + "    " + ui.PadLeft("", portW) + "  " +
			d.theme.Dim(fmt.Sprintf("└─ 还有 %d 个 CVE…", len(port.CVEs)-3)))
	}

	if banner := sanitizeBanner(port.Banner); banner != "" && d.width >= 92 {
		d.line(dashIndent + "    " + ui.PadLeft("", portW) + "  " +
			d.theme.Dim(ui.Truncate(banner, d.width-24)))
	}
}

// columns 根据终端宽度返回端口/服务/版本列宽。
func (d *dashboard) columns() (portW, svcW, verW int) {
	switch {
	case d.width >= 92:
		return 9, 18, 18
	case d.width >= 72:
		return 9, 14, 12
	default:
		return 8, 12, 0
	}
}

func (d *dashboard) filteredSection(ports []model.PortResult) {
	d.line(dashIndent + d.theme.Accent("▎") + " " + d.theme.Bold("被过滤") +
		d.theme.Dim(fmt.Sprintf(" · %d", len(ports))) + d.theme.Dim("  ·  可能被防火墙拦截"))
	d.blank()

	portW, svcW, _ := d.columns()
	for _, port := range ports {
		service := port.Service.Name
		if service == "" || service == "unknown" {
			service = "未知服务"
		}
		portText := fmt.Sprintf("%d/%s", port.Port, strings.ToLower(defaultString(port.Protocol, "tcp")))
		d.line(dashIndent + "    " +
			d.theme.Dim(ui.PadLeft(portText, portW)) + "  " +
			d.theme.Dim(ui.PadRight(ui.Truncate(service, svcW), svcW)) + "  " +
			d.theme.Warn("◐ 过滤"))
	}
	d.blank()
}

func (d *dashboard) footer(result model.ScanResult, open, filtered []model.PortResult) {
	d.rule()

	cveCount := countCVEs(result)
	if cveCount == 0 {
		d.line(dashIndent + d.theme.OK("✓") + " " + d.theme.Dim("未发现已知 CVE 漏洞"))
	} else {
		d.line(dashIndent + d.theme.Bad("⚠") + " " +
			d.theme.BadBold(fmt.Sprintf("发现 %d 个 CVE 漏洞", cveCount)) +
			d.theme.Dim(fmt.Sprintf(" · 最高 CVSS %.1f", maxCVSS(result))))
	}

	if len(open) > 0 {
		services := distinctServices(open, 4)
		if services != "" {
			d.line(dashIndent + d.theme.Dim("↪ 下一步  ") +
				d.theme.Cyan("qiankunquan vuln -s "+services))
		}
		target := result.Target
		if target == "" {
			target = result.OriginalTarget
		}
		hint := fmt.Sprintf("qiankunquan scan -t %s -p top1000 -f json -o result.json", target)
		d.line(dashIndent + d.theme.Dim("↪ 深挖    ") +
			d.theme.Dim(ui.Truncate(hint, max(10, d.width-14))))
	}
	d.line("")
}

// ---------- 数据处理辅助 ----------

func splitPorts(ports []model.PortResult) (open, filtered []model.PortResult) {
	for _, p := range ports {
		switch p.State {
		case "open":
			open = append(open, p)
		case "filtered":
			filtered = append(filtered, p)
		}
	}
	sort.Slice(open, func(i, j int) bool { return open[i].Port < open[j].Port })
	sort.Slice(filtered, func(i, j int) bool { return filtered[i].Port < filtered[j].Port })
	return open, filtered
}

type portGroup struct {
	name  string
	order int
	ports []model.PortResult
}

func groupByCategory(ports []model.PortResult) []portGroup {
	index := map[string]*portGroup{}
	for _, port := range ports {
		name, order := serviceCategory(port.Port, port.Service.Name)
		group, ok := index[name]
		if !ok {
			group = &portGroup{name: name, order: order}
			index[name] = group
		}
		group.ports = append(group.ports, port)
	}

	groups := make([]portGroup, 0, len(index))
	for _, group := range index {
		sort.Slice(group.ports, func(i, j int) bool { return group.ports[i].Port < group.ports[j].Port })
		groups = append(groups, *group)
	}
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].order != groups[j].order {
			return groups[i].order < groups[j].order
		}
		return groups[i].name < groups[j].name
	})
	return groups
}

func countCVEs(result model.ScanResult) int {
	total := 0
	for _, port := range result.Ports {
		total += len(port.CVEs)
	}
	return total
}

func maxCVSS(result model.ScanResult) float64 {
	maxScore := 0.0
	for _, port := range result.Ports {
		for _, cve := range port.CVEs {
			if cve.Score > maxScore {
				maxScore = cve.Score
			}
		}
	}
	return maxScore
}

func overallRisk(result model.ScanResult) string {
	rank := map[string]int{"低": 1, "中": 2, "高": 3, "严重": 4}
	best := 0
	for _, port := range result.Ports {
		level := port.RiskLevel
		if level == "" {
			level = riskLevelOf(port.CVEs)
		}
		if r, ok := rank[level]; ok && r > best {
			best = r
		}
	}
	switch best {
	case 4:
		return "严重"
	case 3:
		return "高"
	case 2:
		return "中"
	default:
		return "低"
	}
}

func riskLevelOf(cves []model.CVEDetail) string {
	maxScore := 0.0
	for _, cve := range cves {
		if cve.Score > maxScore {
			maxScore = cve.Score
		}
	}
	return severityLabel(maxScore)
}

func severityLabel(score float64) string {
	switch {
	case score >= 9.0:
		return "严重"
	case score >= 7.0:
		return "高"
	case score >= 4.0:
		return "中"
	default:
		return "低"
	}
}

func sortedCVEs(cves []model.CVEDetail, limit int) []model.CVEDetail {
	sorted := make([]model.CVEDetail, len(cves))
	copy(sorted, cves)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Score > sorted[j].Score })
	if limit > 0 && len(sorted) > limit {
		sorted = sorted[:limit]
	}
	return sorted
}

func distinctServices(ports []model.PortResult, limit int) string {
	seen := map[string]struct{}{}
	var names []string
	for _, port := range ports {
		name := strings.ToLower(strings.TrimSpace(port.Service.Name))
		if name == "" || name == "unknown" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		names = append(names, name)
		if len(names) >= limit {
			break
		}
	}
	return strings.Join(names, ",")
}

// sanitizeBanner 清理 banner 中的二进制/控制字符。
// MySQL、PostgreSQL 的握手包、SSH 首行之后的密钥交换包都是二进制，
// 直接打印会污染终端；这里只在第一个不可打印字符处截断，保留可读前缀。
func sanitizeBanner(raw string) string {
	if raw == "" {
		return ""
	}
	clean := ui.StripANSI(raw)

	parts := make([]string, 0, 4)
	for _, line := range strings.Split(clean, "\n") {
		text, ok := bannerLinePrefix(line)
		if !ok {
			continue
		}
		parts = append(parts, text)
		if len(parts) == 4 {
			break
		}
	}

	out := strings.Join(strings.Fields(strings.Join(parts, " ")), " ")
	if len(out) < 6 {
		return ""
	}
	return out
}

// bannerLinePrefix 返回一行中位于第一个不可打印字符之前的可读文本。
// 少于 6 个字符的前缀视为噪声丢弃。
func bannerLinePrefix(line string) (string, bool) {
	cut := line
	if idx := strings.IndexFunc(line, func(r rune) bool { return r < 0x20 || r > 0x7e }); idx >= 0 {
		cut = line[:idx]
	}
	cut = strings.TrimSpace(cut)
	if len(cut) < 6 {
		return "", false
	}
	return cut, true
}

// prettyDuration 把 "2.525153916s" 这类原始时长格式化成易读形式。
func prettyDuration(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "—"
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return raw
	}
	switch {
	case d >= time.Minute:
		return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
	case d >= time.Second:
		return fmt.Sprintf("%.2fs", d.Seconds())
	case d >= time.Millisecond:
		return fmt.Sprintf("%.0fms", float64(d.Microseconds())/1000)
	default:
		return d.String()
	}
}

func defaultString(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
