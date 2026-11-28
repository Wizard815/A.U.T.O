//go:build !linux

package bench

import "os"

// dropCache: other systems keep the file cached, so the read number is high.
func dropCache(*os.File) {}
