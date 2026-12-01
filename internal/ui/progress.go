package ui

import (
	"fmt"
	"io"
	"time"
)

// spinnerFrames 用几何图形字符，Termux / 常见终端字体均可渲染。
var spinnerFrames = []string{"◐", "◓", "◑", "◒"}

// Progress 渲染单行实时进度（扫描中），仅在 enabled 时输出。
//
// 输出形如：
//
//	◐ 扫描 localhost  ████████░░░░░░░░  512/2048 端口 · 开放 3 · 1.2s
type Progress struct {
	out     io.Writer
	enabled bool
	width   int

	label   string
	done    int
	total   int
	found   int
	started time.Time
	last    time.Time
	frame   int
	drawn   bool
}

// NewProgress 创建进度渲染器；enabled=false 时所有方法均为空操作。
func NewProgress(out io.Writer, width int, enabled bool) *Progress {
	if width <= 0 {
		width = 100
	}
	return &Progress{out: out, enabled: enabled, width: width}
}

// Start 开始一个新的进度阶段。
func (p *Progress) Start(label string, total int) {
	if p == nil || !p.enabled {
		return
	}
	p.label = label
	p.total = total
	p.done = 0
	p.found = 0
	p.frame = 0
	p.started = time.Now()
	p.last = time.Time{}
	p.draw()
}

// Tick 记录完成一个端口；found 为当前累计发现数，会做节流重绘。
func (p *Progress) Tick(found int) {
	if p == nil || !p.enabled {
		return
	}
	p.done++
	p.found = found
	if time.Since(p.last) < 80*time.Millisecond && p.done < p.total {
		return
	}
	p.frame = (p.frame + 1) % len(spinnerFrames)
	p.draw()
}

// Done 结束进度并清除该行。
func (p *Progress) Done() {
	if p == nil || !p.enabled || !p.drawn {
		return
	}
	fmt.Fprint(p.out, "\r\x1b[K")
	p.drawn = false
}

func (p *Progress) draw() {
	elapsed := time.Since(p.started).Seconds()
	spinner := spinnerFrames[p.frame]

	// 固定部分宽度，剩余给进度条
	head := fmt.Sprintf("%s 扫描 %s", spinner, p.label)
	tail := fmt.Sprintf("%d/%d 端口 · 开放 %d · %.1fs", p.done, p.total, p.found, elapsed)

	barWidth := p.width - Width(head) - Width(tail) - 4
	if barWidth < 8 {
		barWidth = 8
	}
	if barWidth > 40 {
		barWidth = 40
	}

	line := fmt.Sprintf("%s  %s  %s", head, Bar(p.done, p.total, barWidth), tail)
	line = Fit(line, p.width)
	fmt.Fprint(p.out, "\r"+line+"\x1b[K")
	p.last = time.Now()
	p.drawn = true
}
