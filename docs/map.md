# The map

`/map` on the hub draws every app and machine as a box, with the connections between them.

- **Flow** (what opens first) reads top to bottom: agents and other callers, Argos, then each machine's engine, model and GPU. Cables light only for requests Argos counted; tap an agent to light its own path. The engine comes from what Argos runs for the model; where it doesn't say, the box reads "not named". Engines and GPUs with nothing loaded wait behind one button. **Everything** is the list below.
- **Cards** are machines (the home screen's list, `/screen`), closed to a summary until tapped. Inside each, from the top: apps, Argos, model engines, models loaded, GPUs, other containers, models not loaded. Containers come from the agent reports, engines and GPUs from Argos. Apps nobody's agent sees stand in their own card. The browser lays the boxes out in a grid, so none can sit on another.
- **Colour:** green up, orange needs a look, red down, dashed not watched or not loaded. **Find** and the **Active / Problems** filter narrow the cards and open those that match.
- **Cables** (Flow only) are the known connections (`internal/hub/maplinks.json`). A cable is lit only when something was seen on it: a model request Argos counted in the last hour, an engine answering right now, or an agent reporting in. The rest stay grey.
- **Bees** are A.U.T.O's jobs: in Flow a dot travels while a look or fix runs; in Everything the box says it is being checked.
- **Tap a box** for its connections and actions. Actions are the ones on that machine's `agent.yaml` list, run through the same route as the dashboard (pressing a fix is your Yes). "Ask T.I.T.A.N to check" starts T.I.T.A.N's `check` run and nothing else.
- In Flow, drag to pan, wheel or pinch to zoom.
- Signed out, `/map` and `/screen` send you to A.U.T.O's sign-in and back again. A sign-in lasts 14 days.

## Settings

| Variable | What |
|---|---|
| `AUTO_ARGOS_URL`, `AUTO_ARGOS_KEY` | shared with the home screen; without them no model cable lights |
| `AUTO_TITAN_URL`, `AUTO_TITAN_KEY` | T.I.T.A.N's run gateway. On T.I.T.A.N set `TITAN_GATEWAY_KEY_AUTO` to the same value, `TITAN_GATEWAY_SCOPES_AUTO=read`, and `TITAN_GATEWAY_ROLE_AUTO` to the role that may check services |
| `AUTO_MAP_FILE` | your own apps and connections, in the shape of `maplinks.json` |
| `AUTO_MAP_TOKEN` | turns on the look-only view |
| `AUTO_MAP_FRAME` | addresses allowed to show it in a frame, e.g. the Home Assistant and Pondering Orb addresses |

## The look-only view

`https://<hub>/map/embed#token=<AUTO_MAP_TOKEN>`, for a Home Assistant webpage card or a Pondering Orb panel. It shows names, up or down, and cables. It has no actions, problem text or job names. The part after `#` isn't sent to the server or its logs.

Both addresses must be on the same scheme (a page served over https can't frame an http hub). It names every app and machine, so don't put it on a family screen.
