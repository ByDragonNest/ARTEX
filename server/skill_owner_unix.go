//go:build unix

package server

import (
	"io/fs"
	"os"
	"syscall"
)

// keepOwner gives path the owner and group of fi, the file it is about to replace.
// Best effort: without the right to change them the new file stays ours.
func keepOwner(path string, fi fs.FileInfo) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		_ = os.Lchown(path, int(st.Uid), int(st.Gid))
	}
}
