//go:build !unix

package importer

import "os"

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
	return fileStatSig{
		exists: true,
		size:   info.Size(),
		modNS:  info.ModTime().UnixNano(),
	}, nil
}
