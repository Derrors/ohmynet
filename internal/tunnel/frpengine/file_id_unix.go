//go:build unix

package frpengine

import (
	"fmt"
	"os"
	"syscall"
)

func logFileIdentity(fi os.FileInfo) string {
	if fi == nil {
		return "0"
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
		return fmt.Sprintf("%x-%x", uint64(st.Dev), uint64(st.Ino))
	}
	return fmt.Sprintf("t%x", fi.ModTime().UnixNano())
}
