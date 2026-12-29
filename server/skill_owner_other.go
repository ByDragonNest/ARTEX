//go:build !unix

package server

import "io/fs"

// keepOwner has nothing to keep where files have no unix owner.
func keepOwner(string, fs.FileInfo) {}
