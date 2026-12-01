// 通过 `go build ./cmd` 构建时使用的入口，逻辑与仓库根目录的 main.go 相同。
package main

import (
	"os"

	"QianKunQuan/internal/app"
)

func main() {
	os.Exit(app.Run())
}
