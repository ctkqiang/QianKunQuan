// 乾坤圈 QianKunQuan 入口。
//
// 仓库根目录与 cmd/ 下各有一份极简 main，实际逻辑在 internal/app。
// 因此下面这些写法都可以工作：
//
//	go run main.go scan -t localhost
//	go run . scan -t localhost
//	go run ./cmd scan -t localhost
package main

import (
	"os"

	"QianKunQuan/internal/app"
)

func main() {
	os.Exit(app.Run())
}
