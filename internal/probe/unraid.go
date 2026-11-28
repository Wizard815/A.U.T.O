package probe

import (
	"bufio"
	"os"
	"strconv"
	"strings"

	"github.com/wizard815/auto/internal/report"
)

// unraid reads the array from emhttp's state files (on the host under
// HOST_ROOT when the agent runs in a container). Not on Unraid: nil.
func unraid() *report.Unraid {
	v := readINI(hostPath("/var/local/emhttp/var.ini"))
	if len(v) == 0 {
		return nil
	}
	vars := v[""]
	u := &report.Unraid{ArrayState: vars["mdState"]}
	pos, size := num(vars["mdResyncPos"]), num(vars["mdResyncSize"])
	if size == 0 {
		size = num(vars["mdResync"])
	}
	if pos > 0 && size > 0 {
		u.ParityRunning, u.ParityPct = true, round(float64(pos)*100/float64(size))
	}
	u.ParityErrors, u.ParityAt = num(vars["sbSyncErrs"]), num(vars["sbSynced2"])
	if u.ParityAt == 0 {
		u.ParityAt = num(vars["sbSynced"])
	}
	for name, d := range readINI(hostPath("/var/local/emhttp/disks.ini")) {
		if name == "" || d["status"] == "" || strings.HasPrefix(d["status"], "DISK_NP") {
			continue // empty slots
		}
		if d["name"] == "flash" {
			continue
		}
		u.Disks = append(u.Disks, report.UnraidDisk{Name: firstOf(d["name"], name), Device: d["device"], Status: d["status"],
			TempC: num(d["temp"]), Errors: num(d["numErrors"]), Type: d["type"]})
	}
	sortDisks(u.Disks)
	return u
}

func firstOf(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func num(s string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64) // "*" (spun down) reads as 0
	return n
}

// readINI reads emhttp's format: ["section"] lines, then key="value".
func readINI(path string) map[string]map[string]string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	out := map[string]map[string]string{"": {}}
	sec := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]") {
			sec = strings.Trim(l, `[]"`)
			out[sec] = map[string]string{}
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if ok {
			out[sec][strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	return out
}

func sortDisks(ds []report.UnraidDisk) {
	rank := func(n string) string {
		switch {
		case strings.HasPrefix(n, "parity"):
			return "0" + n
		case strings.HasPrefix(n, "disk"):
			return "1" + strings.Repeat("0", 4-min(4, len(n)-4)) + n[4:]
		}
		return "2" + n
	}
	for i := 1; i < len(ds); i++ {
		for j := i; j > 0 && rank(ds[j].Name) < rank(ds[j-1].Name); j-- {
			ds[j], ds[j-1] = ds[j-1], ds[j]
		}
	}
}
