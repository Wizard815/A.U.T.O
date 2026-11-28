// Package offline packs a short report into text that fits in a QR code,
// for a machine (usually the USB stick) with no network at all. Scan it with
// the phone, paste it on the hub's Add page, and the hub files it.
package offline

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"rsc.io/qr"

	"github.com/wizard815/auto/internal/report"
)

const Prefix = "AUTO1:"

// MaxText keeps the QR readable on a phone from a monitor (version ~25).
const MaxText = 1400

// Summary is the short form.
type Summary struct {
	Name   string     `json:"n"`
	Model  string     `json:"m,omitempty"`
	Serial string     `json:"s,omitempty"` // already hashed
	OS     string     `json:"o,omitempty"`
	At     time.Time  `json:"t"`
	CPU    float64    `json:"c"`
	Mem    float64    `json:"r"`
	Disk   float64    `json:"d"` // fullest disk %
	TempC  float64    `json:"h,omitempty"`
	Find   [][]string `json:"f,omitempty"` // [severity, summary]
	Bench  []float64  `json:"b,omitempty"` // cpu_all, mem, write, read
}

func FromReport(r report.Report, serialHash string) Summary {
	s := r.Snapshot
	sum := Summary{Name: s.Host.Name, Model: s.Host.Model, Serial: serialHash, OS: s.Host.Platform, At: s.TakenAt.Truncate(time.Second),
		CPU: s.CPU.UsedPct, Mem: s.Mem.UsedPct}
	for _, d := range s.Disks {
		if d.UsedPct > sum.Disk {
			sum.Disk = d.UsedPct
		}
	}
	for _, t := range s.Temps {
		if t.C > sum.TempC {
			sum.TempC = t.C
		}
	}
	if b := s.Bench; b != nil {
		sum.Bench = []float64{b.CPUAllScore, b.MemMBs, b.DiskWriteMB, b.DiskReadMB}
	}
	for _, f := range r.Findings {
		sum.Find = append(sum.Find, []string{f.Severity, f.Summary})
	}
	return sum
}

// Encode packs the summary, dropping findings from the end until it fits.
func Encode(s Summary) string {
	for {
		b, _ := json.Marshal(s)
		var buf bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		zw.Write(b)
		zw.Close()
		t := Prefix + base64.RawURLEncoding.EncodeToString(buf.Bytes())
		if len(t) <= MaxText || len(s.Find) == 0 {
			return t
		}
		s.Find = s.Find[:len(s.Find)-1]
	}
}

func Decode(t string) (Summary, error) {
	var s Summary
	t = strings.TrimSpace(t)
	if !strings.HasPrefix(t, Prefix) {
		return s, errors.New("that isn't an A.U.T.O offline code (it starts with AUTO1:)")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(t, Prefix))
	if err != nil {
		return s, errors.New("the code is cut short or mistyped")
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return s, errors.New("the code is cut short or mistyped")
	}
	b, err := io.ReadAll(io.LimitReader(zr, 64<<10))
	if err != nil {
		return s, errors.New("the code is cut short or mistyped")
	}
	if err := json.Unmarshal(b, &s); err != nil || s.Name == "" {
		return s, errors.New("the code doesn't hold a report")
	}
	return s, nil
}

// Terminal draws the text as a QR code with Unicode half blocks, two rows
// per line, dark on light so phones read it off a black console.
func Terminal(text string) (string, error) {
	code, err := qr.Encode(text, qr.L)
	if err != nil {
		return "", err
	}
	n := code.Size
	quiet := 2
	black := func(x, y int) bool {
		if x < 0 || y < 0 || x >= n || y >= n {
			return false
		}
		return code.Black(x, y)
	}
	var sb strings.Builder
	for y := -quiet; y < n+quiet; y += 2 {
		for x := -quiet; x < n+quiet; x++ {
			top, bot := black(x, y), black(x, y+1)
			switch {
			case !top && !bot:
				sb.WriteRune('█')
			case top && !bot:
				sb.WriteRune('▄')
			case !top && bot:
				sb.WriteRune('▀')
			default:
				sb.WriteRune(' ')
			}
		}
		sb.WriteByte('\n')
	}
	return sb.String(), nil
}
