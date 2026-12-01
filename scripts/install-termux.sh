#!/usr/bin/env bash
#
# 乾坤圈 QianKunQuan - Termux 一键安装脚本
#
# 用法:
#   pkg install -y git
#   git clone https://github.com/ctkqiang/QianKunQuan.git
#   cd QianKunQuan && ./scripts/install-termux.sh
#
# 环境变量:
#   QKQ_SRC   源码目录（默认 $HOME/.local/src/QianKunQuan）
#   QKQ_REPO  仓库地址（默认上游 GitHub）
#
set -euo pipefail

REPO="${QKQ_REPO:-https://github.com/ctkqiang/QianKunQuan.git}"
SRC="${QKQ_SRC:-$HOME/.local/src/QianKunQuan}"

info() { printf '\033[1;36m[乾坤圈]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[警告]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[错误]\033[0m %s\n' "$*" >&2; exit 1; }

# 1. 环境检查：本脚本只面向 Termux/Android
if [ -z "${PREFIX:-}" ]; then
    die "未检测到 \$PREFIX，请在 Termux 中运行本脚本"
fi
if [ ! -d "$PREFIX/bin" ]; then
    die "\$PREFIX/bin 不存在，请在 Termux 中运行本脚本"
fi

if [ -n "${TERMUX_VERSION:-}" ] || printf '%s' "$PREFIX" | grep -q "com.termux"; then
    info "检测到 Termux ($PREFIX)"
else
    warn "未检测到 Termux 特征，仍按 \$PREFIX=$PREFIX 安装"
fi

# 2. 安装依赖：纯 Go SQLite 驱动意味着不需要 clang/cgo
missing=""
for pkg in go git; do
    if ! command -v "$pkg" >/dev/null 2>&1; then
        missing="$missing $pkg"
    fi
done

if [ -n "$missing" ]; then
    info "安装依赖:$missing"
    pkg update -y >/dev/null 2>&1 || warn "pkg update 失败，继续尝试安装"
    # shellcheck disable=SC2086
    pkg install -y $missing
fi

command -v go >/dev/null 2>&1 || die "go 未安装成功，请手动执行: pkg install golang"

# 3. 准备源码
if [ -d "$SRC/.git" ]; then
    info "更新源码: $SRC"
    git -C "$SRC" fetch --depth=1 origin >/dev/null 2>&1 || warn "git fetch 失败，使用现有源码"
    git -C "$SRC" pull --ff-only >/dev/null 2>&1 || warn "git pull 失败，使用现有源码"
else
    info "克隆源码到: $SRC"
    mkdir -p "$(dirname "$SRC")"
    git clone --depth=1 "$REPO" "$SRC"
fi

# 4. 编译（CGO_ENABLED=0：无需 clang，Termux 上开箱即用）
cd "$SRC"
VERSION="$(git describe --tags --always --dirty 2>/dev/null || echo dev)"
COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
BUILDTIME="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

info "编译中 (version=$VERSION)..."
CGO_ENABLED=0 go build \
    -trimpath \
    -ldflags="-s -w -X 'QianKunQuan/internal/app.Version=$VERSION' -X 'QianKunQuan/internal/app.CommitHash=$COMMIT' -X 'QianKunQuan/internal/app.BuildTime=$BUILDTIME'" \
    -o "$PREFIX/bin/qiankunquan" \
    ./cmd

info "安装完成: $PREFIX/bin/qiankunquan"
echo
qiankunquan env || true
echo
info "开始使用: qiankunquan scan -t example.com -p top100"
