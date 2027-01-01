# The map

`/map` on the hub draws every app and machine as a box, with the connections between them.

- **Map** (what opens first) is one large canvas: agents and other callers on top, Argos under them, then a column per machine. Each machine is a region: engine, model and GPU rows first, then idle engines and GPUs, then one panel per kind of thing (`groups` in `maplinks.json`, first match wins). Tap a panel name to zoom to it. Boxes keep the same places. It starts zoomed to fit; pan, pinch or wheel to zoom, tap a machine's name to zoom to it, use the overview in the corner to jump, and **Fit** to go back. Cables light only for requests Argos counted. A model box names who uses it (seen in the last day, or listed under `set_up` in `maplinks.json`) and its size (a moving green line means it was asked; a steady blue one only that something is set up to use it); the card box shows how full the card is (Argos gives no per-model memory). The engine comes from what Argos runs for the model; where it doesn't say, the box reads "not named".
- Agents that call each other have a line arching over them; apps an agent calls directly (or that call it) hang under it. Only model requests go down through Argos.
- A model split over cards gets a box for each card.
- **Ignore: not an error** (side panel of a red or amber box) stops it counting, and its container finding isn't raised, until **Stop ignoring**.
- **List** is the same boxes as cards, one per machine, closed to a summary until tapped.
- T.I.T.A.N is asked by the id it knows a box by: `docker-<container>` on Argos's machine, and the ids under `titan_on` in `maplinks.json` elsewhere. Anything else has no check button.
- A machine named in `AUTO_SCREEN_NODES` keeps its column even when nothing reports it.
- **Colour:** green up, orange needs a look, red down, dashed not watched or not loaded. **Find** and the **Active / Problems** filter narrow the cards and open those that match.
- **Cables** (Map only) are the known connections (`internal/hub/maplinks.json`). A cable is lit only when something was seen on it: a model request Argos counted in the last hour, an engine answering right now, or an agent reporting in. The rest stay grey.
- **Bees** are A.U.T.O's jobs: in Flow a dot travels while a look or fix runs; in List the box says it is being checked.
- **Tap a box** for its connections and actions. Actions are the ones on that machine's `agent.yaml` list, run through the same route as the dashboard (pressing a fix is your Yes). "Ask T.I.T.A.N to check" starts T.I.T.A.N's `check` run and nothing else.
- The map is the front page: opening `/` (or signing in) goes to `/map`, and its Dashboard button goes to `/?dash=1`.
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
