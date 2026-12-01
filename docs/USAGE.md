# 乾坤圈 QianKunQuan - 使用说明

> 本文档对应当前版本（2.0.x 子命令架构）。旧的 `./QianKunQuan -target ...`
> 单命令写法已经废弃，请使用 `qiankunquan <子命令> [选项]`。
>
> 源码运行方式（三种入口等价）：`go run . <命令>`、`go run main.go <命令>`、
> `go run ./cmd <命令>`。
>
> 手机端请看 [TERMUX.md](TERMUX.md)。

---

## 1. 命令总览

```
qiankunquan <命令> [选项]

侦察类:
  scan         端口扫描与服务识别
  web          Web 应用侦察（目录爆破 + CMS 识别 + WAF 检测）
  subdomain    子域名枚举
  full         全量侦察（子域名 + 端口 + Web + 攻击路径 + 报告）

利用类:
  vuln         漏洞利用索引（按服务/CVE/CNVD/CMS 查 POC/EXP）
  attack       攻击路径推荐（基于扫描结果生成攻击向量）

输出类:
  report       生成红队评估报告（HTML / Markdown）

系统类:
  update       更新漏洞数据库
  env          显示运行环境、数据目录与构建信息
  version      显示版本与构建信息
  help         显示帮助
```

任何子命令都可以用 `-h` 查看自己的选项：

```bash
qiankunquan scan -h
qiankunquan full -h
```

---

## 2. scan：端口扫描

```bash
qiankunquan scan -t <目标> [选项]
```

| 选项 | 说明 |
|:---|:---|
| `-t, --target` | 目标：主机 / 域名 / URL / CIDR / IP 段 / 逗号组合（必填） |
| `-p, --ports` | 端口预设或列表，默认 `common` |
| `-m, --mode` | `default` / `fast` / `sneaky` / `deep` |
| `-T, --timeout` | 连接超时（秒），默认 3，优先于模式 |
| `-th, --threads` | 并发线程，默认 200，优先于模式 |
| `--max-hosts` | CIDR/多目标展开上限，默认 1024 |
| `-o, --output` | 输出文件 |
| `-f, --format` | `text` / `json` / `csv` |
| `-v, --verbose` | 详细模式 |
| `--update` | 扫描前先更新 CVE 数据库 |
| `--data-dir` | 数据目录（数据库位置） |

### 端口预设

| 预设 | 说明 |
|:---|:---|
| `common` | 常见服务端口（~53 个，默认） |
| `top100` | 最常见的 100 个 TCP 端口 |
| `top1000` | 1-1024 全端口 + 常用高位端口（1104 个） |
| `full` / `all` | 1-65535 |
| `22,80,443` | 自定义 |
| `1-1000` | 区间 |

### 目标写法

```bash
qiankunquan scan -t example.com -p top100            # 域名
qiankunquan scan -t 192.168.1.10 -p 22,80,443        # 单 IP
qiankunquan scan -t 192.168.1.0/24 -p common         # CIDR（256 台）
qiankunquan scan -t 10.0.0.10-20 -p 22               # IP 段
qiankunquan scan -t "10.0.0.1,example.com" -p 80     # 多目标
qiankunquan scan -t https://example.com/app -p 443   # URL（自动取主机名）
```

已展开的主机会逐个扫描，结果按目标分段输出；多目标 + `-f json` 输出数组，
单目标仍输出单个对象（兼容旧脚本）。

### 示例

```bash
# 常见端口 + 详细模式
qiankunquan scan -t 192.168.1.1 -v

# Top1000，快速模式
qiankunquan scan -t example.com -p top1000 -m fast

# 输出 JSON 文件
qiankunquan scan -t target.com -o result.json -f json

# JSON 直接管道给 jq（日志已改为 stderr）
qiankunquan scan -t target.com -f json | jq '.ports[] | select(.state=="open")'
```

---

## 3. web：Web 应用侦察

```bash
qiankunquan web -u <URL> [选项]
```

```bash
qiankunquan web -u http://example.com                 # 目录 + CMS + WAF + 技术栈
qiankunquan web -u https://target.com -w wordlist.txt # 自定义目录字典
qiankunquan web -u http://target.com --proxy http://127.0.0.1:8080
qiankunquan web -u http://target.com -o web.json -f json
```

主要选项：`--dirscan`、`--cms`、`--waf`、`--tech`、`-th`、`-T`、`--user-agent`、`--cookie`。

---

## 4. subdomain：子域名枚举

```bash
qiankunquan subdomain -d <域名> [选项]
```

```bash
qiankunquan subdomain -d example.com
qiankunquan subdomain -d target.com -w subdomains.txt -o subs.json -f json
```

主要选项：`--dns`、`--http`、`-th`、`-T`。

---

## 5. vuln：漏洞利用索引

```bash
qiankunquan vuln -s redis          # 按服务
qiankunquan vuln --cms thinkphp    # 按 CMS
qiankunquan vuln -cve CVE-2019-0708
qiankunquan vuln --cnvd CNVD-2017-07962
```

选项：`--poc`、`--exp`（是否显示验证/利用命令）、`-o`。

---

## 6. attack：攻击路径推荐

```bash
qiankunquan attack -t example.com               # 先快速扫描再给建议
qiankunquan attack -t 192.168.1.0/28            # 多目标：逐台快速扫描并合并结果
qiankunquan attack -i scan_result.json          # 基于已有扫描结果
qiankunquan attack -t target.com --phase initial -f markdown
qiankunquan attack -t 10.0.0.0/16 --max-hosts 512
```

阶段：`all` / `recon` / `initial` / `lateral` / `exec` / `privesc`。
多目标时每条攻击路径会标注来源主机，例如 `[1] [HIGH] SSH弱口令/密钥 (10.0.0.5)`。

---

## 7. report：红队报告

```bash
qiankunquan report --full -t target.com --company "某某科技" -o report.html
qiankunquan report --full -t 192.168.1.0/30     # 多目标：每台一份，自动命名
qiankunquan report -i scan_result.json -f markdown -o report.md
```

格式：`html`（默认，暗色主题 + ATT&CK 矩阵）/ `markdown`。

多目标时报告按主机名自动命名（`redteam_report_<ip>.html`），
此时不能用 `-o`（会在开始前报错）。

---

## 8. full：全量侦察

```bash
qiankunquan full -t example.com
qiankunquan full -t 192.168.1.0/28 -p top100 -m fast
qiankunquan full -t 192.168.1.10 -o ~/storage/shared/Download/report.html
```

阶段：子域名 → 端口 → Web → 攻击路径 → 漏洞索引 → 报告。

- 多目标（CIDR/逗号）会**逐台**生成报告，文件名按主机名自动命名；
- 多目标时不能配合 `-o`（会在开始前报错）；
- 可用 `--subdomain=false --web=false` 等关闭单个阶段。

---

## 9. update / env / version

```bash
qiankunquan update                                # 更新 NVD CVE 数据
qiankunquan update --data-dir ~/qkq-data          # 指定数据目录
qiankunquan env                                   # 环境自检
qiankunquan env -f json                           # 机器可读
qiankunquan --version                             # 版本 + 构建信息
```

---

## 10. 数据目录

运行时数据（CVE 数据库、feed 缓存）优先落在：

1. `--data-dir`
2. `$QIANXUNQUAN_DATA_DIR`
3. Termux：`$PREFIX/var/lib/qiankunquan`
4. `$XDG_DATA_HOME/qiankunquan`
5. `~/.local/share/qiankunquan`
6. 兜底 `./.qiankunquan`

`qiankunquan env` 会显示最终路径与来源。

---

## 11. 输出与终端界面

- 扫描结果写 **stdout**，日志写 **stderr**，可安全管道；
- `-f json`：单目标为对象，多目标为数组（含 `scanned_ports/open_ports/closed_ports`）；
- `-f csv`：多目标时多一列“目标”；
- 参数错误、目标解析失败等返回非 0 退出码，并打印 `[错误] ...`。

### 实时进度

扫描过程中（`text` 输出、非详细模式、stdout 是终端时）会显示单行进度：

```
◐ 扫描 localhost  ████████████████████░░░░░░░░  512/2048 端口 · 开放 3 · 1.2s
```

扫描结束自动清行，再输出完整仪表盘；`-f json/csv`、`-o` 写文件或 `-v`
详细模式下自动关闭，不会污染结果。

### 文本仪表盘

`text` 输出会自动适配终端宽度（58–200 列）并按语义分组展示：

- 头部：目标 / 耗时 / 端口预设 / 并发 / 状态 / 模式；
- 概览：开放·过滤·关闭·漏洞·总体风险 + 开放率进度条；
- 端口按 **远程访问 / Web / 数据库 / 文件共享 / 基础设施** 等类别分组；
- 端口行显示服务、版本、banner（宽度 ≥92 时），有 CVE 时展示风险徽章和前 3 条漏洞；
- 尾部给出下一步命令建议。

相关环境变量：

| 变量 | 作用 |
|:---|:---|
| `NO_COLOR` / `QKQ_COLOR=never` | 关闭颜色 |
| `QKQ_COLOR=always` | 强制颜色（如 `qiankunquan scan ... \| less -R`） |
| `QKQ_WIDTH=80` | 指定渲染宽度 |
| `QKQ_PROGRESS=always` / `never` | 强制显示/隐藏扫描进度行（默认仅 TTY + 非 `-v` 显示） |

写文件（`-o`）时自动使用无颜色、100 列固定宽度，便于归档与 diff。

---

## 12. 常见问题

**Q: `无效的端口号: top1000`？**
旧版本没有实现预设，升级到当前版本即可（预设已支持）。

**Q: 没有 CVE 数据？**
先 `qiankunquan update`（需要外网），再用 `qiankunquan env` 确认数据库路径。

**Q: 编译报 `CGO_ENABLED` 相关错误？**
本项目已不需要 CGO：`CGO_ENABLED=0 go build -o qiankunquan ./cmd`。

**Q: Termux 上怎么安装？**
见 [TERMUX.md](TERMUX.md)，或直接 `./scripts/install-termux.sh`。

**Q: 域名解析失败怎么办？**
`qiankunquan env` 会显示当前使用的 DNS 配置；程序会回退到
`$PREFIX/etc/resolv.conf`（详见 TERMUX.md 5.2，
也可用 `QIANXUNQUAN_RESOLV_CONF` 显式指定）。
