package hub

import (
	"context"
	"errors"
	"net/http"

	"github.com/wizard815/auto/internal/hub/brain"
	"github.com/wizard815/auto/internal/hub/db"
)

// Wizard's "Model calls" switch. Off stops every model call (the decision
// model and the chat model) without stopping the hub: reports, rules, memory,
// fixes and the page keep working, and findings the decision model would have
// looked at go to Wizard (escalate). It is saved, so it stays off across
// restarts.
//
//	GET /api/model-calls  {"on": true}
//	PUT /api/model-calls  {"on": false}

const settingModelCalls = "model_calls"

func (h *Hub) modelSwitch() *brain.Switch {
	if h.Brain == nil || h.Brain.Models == nil {
		return nil
	}
	return h.Brain.Models.Switch
}

// LoadModelCalls applies the saved switch. startOff (AUTO_MODEL_CALLS=off)
// turns model calls off at start and saves that.
func (h *Hub) LoadModelCalls(ctx context.Context, startOff bool) error {
	if h.modelSwitch() == nil {
		return nil
	}
	if startOff {
		return h.SetModelCalls(ctx, false)
	}
	v, ok, err := h.DB.Setting(ctx, settingModelCalls)
	if err != nil {
		return err
	}
	h.modelSwitch().Set(!ok || v != "off")
	return nil
}

// ModelCallsOn reports whether model calls may run.
func (h *Hub) ModelCallsOn() bool { return h.modelSwitch().On() }

// SetModelCalls turns model calls on or off, saves it, and notes it.
func (h *Hub) SetModelCalls(ctx context.Context, on bool) error {
	sw := h.modelSwitch()
	if sw == nil {
		return errors.New("no models are set up")
	}
	v, text := "on", "Model calls switched on."
	if !on {
		v, text = "off", "Model calls switched off."
	}
	if err := h.DB.SetSetting(ctx, settingModelCalls, v); err != nil {
		return err
	}
	sw.Set(on)
	h.event(ctx, db.Event{Kind: "note", Text: text, Data: map[string]any{"model_calls": on}})
	return nil
}

func (h *Hub) modelCallsGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]bool{"on": h.ModelCallsOn()})
}

func (h *Hub) modelCallsPut(w http.ResponseWriter, r *http.Request) {
	var b struct {
		On *bool `json:"on"`
	}
	if err := readJSON(r, 1<<10, &b); err != nil || b.On == nil {
		fail(w, 400, `Send {"on": true} or {"on": false}.`)
		return
	}
	if err := h.SetModelCalls(r.Context(), *b.On); err != nil {
		fail(w, 500, "Couldn't save the switch: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"on": *b.On})
}
