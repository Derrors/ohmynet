//go:build unix

package importer

import (
	"os"
	"syscall"
)

type fileStatSig struct {
	exists bool
	size   int64
	modNS  int64
	dev    uint64
	ino    uint64
}

func statSignature(path string) (fileStatSig, error) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return fileStatSig{exists: false}, nil
		}
		return fileStatSig{}, err
	}
	sig := fileStatSig{
		exists: true,
		size:   info.Size(),
		modNS:  info.ModTime().UnixNano(),
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		sig.dev = uint64(st.Dev)
		sig.ino = uint64(st.Ino)
	}
	return sig, nil
}
