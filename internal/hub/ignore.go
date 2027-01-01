package hub

// Boxes Wizard marked on the map as not an error while they're down.

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/wizard815/auto/internal/report"
)

const ignoredKey = "map.ignored"

// ignoreKey stays the same while a box comes and goes.
func ignoreKey(n MapNode) string {
	if n.Container != "" {
		return n.MachineID + "/" + n.Container
	}
	return n.ID
}

func (h *Hub) ignored(ctx context.Context) (keys []string) {
	v, ok, err := h.DB.Setting(ctx, ignoredKey)
	if err == nil && ok {
		json.Unmarshal([]byte(v), &keys)
	}
	return keys
}

// markIgnored takes the red and amber off ignored boxes. One that is up again
// looks up, and keeps its mark until Wizard takes it off.
func markIgnored(nodes []MapNode, keys []string) {
	for i, n := range nodes {
		if !slices.Contains(keys, ignoreKey(n)) {
			continue
		}
		nodes[i].Ignored = true
		if n.State == "down" || n.State == "warn" {
			nodes[i].State, nodes[i].Problems = "ignored", nil
		}
	}
}

// dropIgnored leaves out the findings for a machine's ignored containers, so
// they raise nothing anywhere.
func (h *Hub) dropIgnored(ctx context.Context, machine string, fs []report.Finding) []report.Finding {
	keys := h.ignored(ctx)
	return slices.DeleteFunc(fs, func(f report.Finding) bool {
		name, ok := strings.CutPrefix(f.Key, "container:")
		return ok && slices.Contains(keys, machine+"/"+name)
	})
}

func (h *Hub) mapIgnore(w http.ResponseWriter, r *http.Request) {
	var b struct {
		ID string
		On bool
	}
	if err := readJSON(r, 4096, &b); err != nil || b.ID == "" {
		fail(w, 400, "send {id, on}")
		return
	}
	ctx := r.Context()
	m, err := h.BuildMap(ctx)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	i := slices.IndexFunc(m.Nodes, func(n MapNode) bool { return n.ID == b.ID })
	if i < 0 {
		fail(w, 404, "that box isn't on the map")
		return
	}
	n := m.Nodes[i]
	h.ignoreMu.Lock()
	defer h.ignoreMu.Unlock()
	keys := slices.DeleteFunc(h.ignored(ctx), func(k string) bool { return k == ignoreKey(n) })
	if b.On {
		keys = append(keys, ignoreKey(n))
	}
	v, err := json.Marshal(keys)
	if err == nil {
		err = h.DB.SetSetting(ctx, ignoredKey, string(v))
	}
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	// What's already open for it goes now, not at the next report.
	if b.On && n.Container != "" {
		open, _ := h.DB.OpenFindings(ctx, n.MachineID)
		for _, f := range open {
			if f.Key == "container:"+n.Container {
				h.DB.Resolve(ctx, f.ID)
			}
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
