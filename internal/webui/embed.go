// Package webui 嵌入构建后的前端静态产物，供控制面单二进制直接提供服务。
package webui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var distFS embed.FS

// FS 返回嵌入式前端静态文件根目录。
func FS() fs.FS {
	sub, err := fs.Sub(distFS, "dist")
	if err != nil {
		panic("failed to load embedded webui dist: " + err.Error())
	}
	return sub
}
