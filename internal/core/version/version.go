// Package version 保存构建时通过 -ldflags 注入的版本信息。
package version

var (
	// Version 语义化版本号，构建时可通过 -ldflags 注入。
	Version = "dev"
	// Commit Git 提交哈希，构建时可通过 -ldflags 注入。
	Commit = "unknown"
	// BuildTime 构建时间（RFC3339），构建时可通过 -ldflags 注入。
	BuildTime = "unknown"
)

// Info 表示对外返回的版本元数据。
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildTime string `json:"build_time"`
}

// Current 返回当前二进制的版本元数据。
func Current() Info {
	return Info{
		Version:   Version,
		Commit:    Commit,
		BuildTime: BuildTime,
	}
}
