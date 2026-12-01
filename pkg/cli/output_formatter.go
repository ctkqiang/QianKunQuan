package cli

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"QianKunQuan/internal/model"
	"QianKunQuan/internal/ui"
)

type OutputFormatter struct {
	format  string
	version string
	meta    ScanMeta
}

func NewOutputFormatter(format, version string) *OutputFormatter {
	return &OutputFormatter{format: format, version: version}
}

func (of *OutputFormatter) PrintResult(result model.ScanResult, outputFile string) error {
	return of.PrintResults([]model.ScanResult{result}, outputFile)
}

// PrintResults 输出一个或多个目标的扫描结果。
// 单目标 JSON 仍为对象，多目标为数组；text 使用终端仪表盘渲染。
func (of *OutputFormatter) PrintResults(results []model.ScanResult, outputFile string) error {
	format := strings.ToLower(of.format)

	var output string
	switch format {
	case "json":
		if len(results) == 1 {
			output = of.formatJSON(results[0])
		} else {
			jsonBytes, err := json.MarshalIndent(results, "", "  ")
			if err != nil {
				return err
			}
			output = string(jsonBytes)
		}
	case "csv":
		var builder strings.Builder
		writer := csv.NewWriter(&builder)
		if len(results) == 1 {
			writer.Write([]string{"端口", "协议", "服务", "版本", "状态", "CVE数量", "最高风险CVE", "风险分数", "风险等级"})
		} else {
			writer.Write([]string{"目标", "端口", "协议", "服务", "版本", "状态", "CVE数量", "最高风险CVE", "风险分数", "风险等级"})
		}
		for _, result := range results {
			for _, row := range csvRows(result) {
				writer.Write(row)
			}
		}
		writer.Flush()
		output = builder.String()
	default:
		// 写文件时不带颜色，并按 100 列固定宽度渲染
		width := ui.DetectWidth()
		theme := ui.DetectTheme()
		if outputFile != "" {
			width = 100
			theme = ui.NewTheme(false)
		}
		var builder strings.Builder
		for i, result := range results {
			if i > 0 {
				builder.WriteString("\n")
			}
			builder.WriteString(renderDashboard(result, renderOptions{
				Width:   width,
				Theme:   theme,
				Version: of.version,
				Meta:    of.meta,
				Index:   i + 1,
				Total:   len(results),
			}))
		}
		output = builder.String()
	}

	if outputFile != "" {
		return os.WriteFile(outputFile, []byte(output), 0644)
	}

	fmt.Print(output)
	return nil
}

func getServiceNameByPort(port int) string {
	switch port {
	case 21:
		return "ftp"
	case 22:
		return "ssh"
	case 23:
		return "telnet"
	case 25:
		return "smtp"
	case 53:
		return "dns"
	case 80:
		return "http"
	case 110:
		return "pop3"
	case 143:
		return "imap"
	case 443:
		return "https"
	case 445:
		return "smb"
	case 1433:
		return "mssql"
	case 1521:
		return "oracle"
	case 3306:
		return "mysql"
	case 3389:
		return "rdp"
	case 5432:
		return "postgresql"
	case 6379:
		return "redis"
	case 8080:
		return "http-proxy"
	case 8443:
		return "https-alt"
	case 9200:
		return "elasticsearch"
	case 27017:
		return "mongodb"
	default:
		return "unknown"
	}
}

func (of *OutputFormatter) formatJSON(result model.ScanResult) string {
	jsonBytes, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Sprintf(`{"error": "%v"}`, err)
	}
	return string(jsonBytes)
}

func (of *OutputFormatter) formatCSV(result model.ScanResult) string {
	var builder strings.Builder
	writer := csv.NewWriter(&builder)
	writer.Write([]string{"端口", "协议", "服务", "版本", "状态", "CVE数量", "最高风险CVE", "风险分数", "风险等级"})
	for _, row := range csvRows(result) {
		writer.Write(row)
	}
	writer.Flush()
	return builder.String()
}

// csvRows 生成单个目标的结果行（不含表头）。
func csvRows(result model.ScanResult) [][]string {
	rows := make([][]string, 0, len(result.Ports))
	for _, port := range result.Ports {
		topCVE := ""
		topScore := 0.0
		for _, cve := range port.CVEs {
			if cve.Score > topScore {
				topScore = cve.Score
				topCVE = cve.CVEID
			}
		}

		riskLevel := port.RiskLevel
		if riskLevel == "" {
			riskLevel = "-"
		}

		rows = append(rows, []string{
			strconv.Itoa(port.Port),
			port.Protocol,
			port.Service.Name,
			port.Service.Version,
			port.State,
			strconv.Itoa(len(port.CVEs)),
			topCVE,
			fmt.Sprintf("%.1f", topScore),
			riskLevel,
		})
	}
	return rows
}
