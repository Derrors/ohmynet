// Command ohmynet 是家庭网络统一控制面主程序入口。
package main

import (
	"fmt"
	"os"

	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"github.com/Derrors/ohmynet/internal/core/server"
	"github.com/Derrors/ohmynet/internal/webui"
	_ "github.com/Derrors/ohmynet/migrations"
)

func main() {
	rt := server.NewRuntime(os.Args[1:], webui.FS())
	if err := rt.Execute(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "ohmynet: %v\n", err)
		os.Exit(1)
	}
}
