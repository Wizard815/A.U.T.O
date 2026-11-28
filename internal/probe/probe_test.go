package probe

import (
	"context"
	"testing"
)

func TestProbe_SmartParse(t *testing.T) {
	s := ParseSmart("/dev/sda", []byte(`{"model_name":"WDC WD80","smart_status":{"passed":true},"ata_smart_attributes":{"table":[{"id":5,"raw":{"value":8}},{"id":197,"raw":{"value":2}}]},"power_on_time":{"hours":40000},"temperature":{"current":38}}`))
	if !s.Passed || s.Reallocated != 8 || s.Pending != 2 || s.PowerOnH != 40000 || s.TempC != 38 {
		t.Fatalf("%+v", s)
	}
	n := ParseSmart("/dev/nvme0", []byte(`{"smart_status":{"passed":true},"nvme_smart_health_information_log":{"percentage_used":91,"media_errors":0}}`))
	if n.WearPct != 91 {
		t.Fatalf("%+v", n)
	}
	u := ParseSmart("/dev/sdc", []byte(`{"smartctl":{"messages":[{"string":"Unknown USB bridge","severity":"error"}]}}`))
	if u.Err != "Unknown USB bridge" {
		t.Fatalf("%+v", u)
	}
}

func TestProbe_TakeRunsHere(t *testing.T) {
	s := Take(context.Background(), Options{Name: "test", Reach: []string{"127.0.0.1:1"}})
	if s.Host.Name != "test" || s.CPU.Threads == 0 || s.Mem.TotalMB == 0 {
		t.Fatalf("%+v", s)
	}
	if len(s.Reach) != 1 || s.Reach[0].OK {
		t.Fatalf("reach %+v", s.Reach)
	}
}

func TestProbe_DemuxLogs(t *testing.T) {
	b := append([]byte{1, 0, 0, 0, 0, 0, 0, 3}, []byte("hi\n")...)
	b = append(b, append([]byte{2, 0, 0, 0, 0, 0, 0, 4}, []byte("err\n")...)...)
	if got := DemuxLogs(b); got != "hi\nerr\n" {
		t.Fatalf("%q", got)
	}
}
