# 乾坤圈 QianKunQuan - 构建与开发入口
#
# 常用命令:
#   make build          本地编译（CGO_ENABLED=0，可直接拷到 Termux 运行）
#   make test           运行单元测试
#   make fmt            格式化代码
#   make release        交叉编译到 dist/（Linux/macOS/Windows/Android）
#   make install-termux 在 Termux 中安装到 $PREFIX/bin

BINARY    ?= qiankunquan
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT    ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILDTIME ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -s -w \
  -X 'QianKunQuan/internal/app.Version=$(VERSION)' \
  -X 'QianKunQuan/internal/app.CommitHash=$(COMMIT)' \
  -X 'QianKunQuan/internal/app.BuildTime=$(BUILDTIME)'

GO ?= go

.PHONY: all run build test vet fmt fmt-check clean release install-termux help

all: build

help:
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) || sed -n '2,12p' $(MAKEFILE_LIST)

## run: 直接运行，例如 make run ARGS="scan -t example.com"
run:
	CGO_ENABLED=0 $(GO) run . $(ARGS)

## build: 本地编译（无 CGO）
build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd

## test: 运行单元测试
test:
	$(GO) test ./...

## vet: 静态检查
vet:
	$(GO) vet ./...

## fmt: 格式化所有 Go 代码
fmt:
	gofmt -w .

## fmt-check: 检查是否所有 Go 代码都已格式化
fmt-check:
	@unformatted="$$(gofmt -l .)"; \
	if [ -n "$$unformatted" ]; then \
		echo "以下文件未格式化，请运行 make fmt:"; \
		echo "$$unformatted"; \
		exit 1; \
	fi

## clean: 清理构建产物
clean:
	rm -rf dist $(BINARY)

## release: 交叉编译所有目标平台到 dist/
release:
	@mkdir -p dist
	@set -e; for target in linux/amd64 linux/arm64 linux/arm darwin/amd64 darwin/arm64 windows/amd64 android/arm64; do \
		goos=$${target%%/*}; goarch=$${target##*/}; \
		ext=""; if [ "$$goos" = "windows" ]; then ext=".exe"; fi; \
		echo "🔨 building $$goos/$$goarch"; \
		CGO_ENABLED=0 GOOS=$$goos GOARCH=$$goarch $(GO) build \
			-trimpath -ldflags "$(LDFLAGS)" \
			-o "dist/$(BINARY)-$(VERSION)-$$goos-$$goarch$$ext" ./cmd; \
	done
	@ls -lh dist

## install-termux: 在 Termux 中安装到 $PREFIX/bin
install-termux: build
	@if [ -z "$${PREFIX:-}" ]; then echo "请在 Termux 中运行（未检测到 \$PREFIX）"; exit 1; fi
	@mkdir -p "$$PREFIX/bin"
	install -m755 $(BINARY) "$$PREFIX/bin/$(BINARY)"
	@echo "✅ 已安装到 $$PREFIX/bin/$(BINARY)"
	@$$PREFIX/bin/$(BINARY) env || true
