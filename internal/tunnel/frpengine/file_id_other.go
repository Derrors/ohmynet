//go:build !unix

package frpengine

import "os"

func logFileIdentity(_ os.FileInfo) string {
	return "0"
}
