//go:build !unix

package frpengine

import (
	"fmt"
	"os"
)

func logFileIdentity(fi os.FileInfo) string {
	if fi == nil {
		return "0"
	}
	return fmt.Sprintf("t%x", fi.ModTime().UnixNano())
}
