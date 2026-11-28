package probe

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProbe_UnraidFromEmhttp(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "var/local/emhttp")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "var.ini"), []byte("mdState=\"STARTED\"\nmdResyncPos=\"250\"\nmdResyncSize=\"1000\"\nsbSyncErrs=\"3\"\nsbSynced2=\"1764000000\"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "disks.ini"), []byte(`["parity"]
name="parity"
device="sdb"
status="DISK_OK"
temp="41"
numErrors="0"
type="Parity"
["disk1"]
name="disk1"
device="sdc"
status="DISK_DSBL"
temp="*"
numErrors="12"
type="Data"
["disk2"]
name="disk2"
status="DISK_NP"
["flash"]
name="flash"
status="DISK_OK"
`), 0o644)
	t.Setenv("HOST_ROOT", root)
	u := unraid()
	if u == nil || u.ArrayState != "STARTED" || !u.ParityRunning || u.ParityPct != 25 || u.ParityErrors != 3 || u.ParityAt != 1764000000 {
		t.Fatalf("%+v", u)
	}
	if len(u.Disks) != 2 {
		t.Fatalf("disks %+v (empty slots and the flash drive should be left out)", u.Disks)
	}
	got := map[string]string{}
	for _, d := range u.Disks {
		got[d.Name] = d.Status
		if d.Name == "disk1" && (d.Errors != 12 || d.TempC != 0 || d.Device != "sdc") {
			t.Fatalf("disk1 %+v", d)
		}
	}
	if got["parity"] != "DISK_OK" || got["disk1"] != "DISK_DSBL" {
		t.Fatalf("%v", got)
	}
	t.Setenv("HOST_ROOT", t.TempDir())
	if unraid() != nil {
		t.Fatal("not Unraid, but got an array")
	}
}
