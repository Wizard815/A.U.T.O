// Package bench is a quick performance check: a few seconds of work that
// shows when a machine got slower than it used to be (thermal throttling,
// a dying disk, a RAM stick running at the wrong speed).
package bench

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/wizard815/auto/internal/report"
)

// Options: Dir is where the disk test file goes (removed afterwards).
type Options struct {
	Dir      string
	DiskMB   int           // default 256
	Duration time.Duration // per CPU and memory test, default 1.5 s
}

func Run(ctx context.Context, o Options) (report.Bench, error) {
	if o.DiskMB <= 0 {
		o.DiskMB = 256
	}
	if o.Duration <= 0 {
		o.Duration = 1500 * time.Millisecond
	}
	b := report.Bench{At: time.Now().UTC(), DiskPath: o.Dir}
	b.CPUScore = hashRate(ctx, 1, o.Duration)
	b.CPUAllScore = hashRate(ctx, runtime.NumCPU(), o.Duration)
	b.MemMBs = memCopy(ctx, o.Duration)
	if o.Dir != "" {
		w, r, err := diskTest(o.Dir, o.DiskMB)
		if err != nil {
			return b, fmt.Errorf("disk test in %s: %v", o.Dir, err)
		}
		b.DiskWriteMB, b.DiskReadMB = w, r
	}
	return b, nil
}

func hashRate(ctx context.Context, workers int, d time.Duration) float64 {
	buf := make([]byte, 1<<20)
	rand.Read(buf)
	var mu sync.Mutex
	total := 0
	var wg sync.WaitGroup
	deadline := time.Now().Add(d)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n := 0
			for time.Now().Before(deadline) && ctx.Err() == nil {
				sha256.Sum256(buf)
				n++
			}
			mu.Lock()
			total += n
			mu.Unlock()
		}()
	}
	wg.Wait()
	return round(float64(total) / d.Seconds())
}

func memCopy(ctx context.Context, d time.Duration) float64 {
	const size = 64 << 20
	a, b := make([]byte, size), make([]byte, size)
	for i := range a {
		a[i] = byte(i)
	}
	start := time.Now()
	n := 0
	for time.Since(start) < d && ctx.Err() == nil {
		copy(b, a)
		n++
	}
	return round(float64(n*size>>20) / time.Since(start).Seconds())
}

func diskTest(dir string, mb int) (write, read float64, err error) {
	f, err := os.CreateTemp(dir, ".auto-bench-*")
	if err != nil {
		return 0, 0, err
	}
	name := f.Name()
	defer os.Remove(name)
	chunk := make([]byte, 4<<20)
	rand.Read(chunk)
	start := time.Now()
	for i := 0; i < mb/4; i++ {
		if _, err := f.Write(chunk); err != nil {
			f.Close()
			return 0, 0, err
		}
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return 0, 0, err
	}
	write = round(float64(mb) / time.Since(start).Seconds())
	dropCache(f)
	f.Close()
	r, err := os.Open(filepath.Clean(name))
	if err != nil {
		return write, 0, err
	}
	defer r.Close()
	start = time.Now()
	for {
		if _, err := r.Read(chunk); err != nil {
			break
		}
	}
	read = round(float64(mb) / time.Since(start).Seconds())
	return write, read, nil
}

func round(f float64) float64 { return float64(int64(f*10+0.5)) / 10 }
