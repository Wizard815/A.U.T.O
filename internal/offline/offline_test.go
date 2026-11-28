package offline

import (
	"strings"
	"testing"
	"time"

	"github.com/wizard815/auto/internal/report"
)

func TestOffline_RoundTripAndFits(t *testing.T) {
	r := report.Report{Snapshot: report.Snapshot{TakenAt: time.Now(), Host: report.Host{Name: "garage-pc", Model: "Dell OptiPlex 7050"},
		Disks: []report.Disk{{Mount: "/", UsedPct: 91}}, Bench: &report.Bench{CPUAllScore: 4000}}}
	for i := 0; i < 200; i++ {
		r.Findings = append(r.Findings, report.Finding{Severity: report.Warn, Summary: strings.Repeat("sda has bad sectors and more words ", 2) + string(rune('a'+i%26))})
	}
	text := Encode(FromReport(r, "abc"))
	if len(text) > MaxText {
		t.Fatalf("code is %d long, over %d", len(text), MaxText)
	}
	s, err := Decode(text)
	if err != nil || s.Name != "garage-pc" || s.Disk != 91 || len(s.Find) == 0 || s.Serial != "abc" {
		t.Fatalf("decode: %+v %v", s, err)
	}
	if _, err := Terminal(text); err != nil {
		t.Fatal(err)
	}
	if _, err := Decode("hello"); err == nil {
		t.Fatal("decoded junk")
	}
}
