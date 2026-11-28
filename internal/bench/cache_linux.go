package bench

import (
	"os"

	"golang.org/x/sys/unix"
)

// dropCache asks Linux to forget the file's pages so the read test reads the disk.
func dropCache(f *os.File) { _ = unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED) }
