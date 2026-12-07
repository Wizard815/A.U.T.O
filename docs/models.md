# Models

A.U.T.O asks Argos for three names. Pick the real models behind them in Argos, local or cloud.

| Name | What it does | Pick |
|---|---|---|
| `auto-decide` | one JSON answer per *new* problem: ok, watch, fix (from the list) or escalate | small and fast, with JSON mode; a 1-4B instruct model is plenty |
| `auto-chat` | only escalated problems: reads logs and history, explains, offers a fix | the best tool-calling model you have |
| `auto-fallback` | used when `auto-chat` doesn't answer | anything that does tool calls |

`AUTO_MIN_CONFIDENCE` (default 0.6): a decision below it goes to the chat model.

When the decision model doesn't answer, the problem goes to the chat model. When neither answers, the problem stays on the page and you get a notice. A.U.T.O never guesses a fix without a model.

## Waiting its turn in Argos

Every call sends `X-Argos-App: auto`. Calls nobody is waiting on (the decision model, and the chat model's first look at a new incident) also send `X-Argos-Priority: low`, so Argos never unloads another app's model for A.U.T.O. They wait for room, up to 3 minutes; then the problem goes to you as if the model didn't answer. A chat turn that answers your own message sends no priority. See Argos's [apps and the scheduler](https://github.com/Wizard815/argos/blob/main/docs/kb/guides/routing/apps-and-the-scheduler.md).

## Switching model calls off

The **Model calls** switch in the page header stops every model call A.U.T.O makes, without stopping the hub. Reports, rules, memory, fixes and the page keep working. A new problem the decision model would have looked at goes straight to you (escalate), and the chat model doesn't look into it. The switch is saved, so it stays off after a restart.

- API: `GET /api/model-calls` gives `{"on": true}`; `PUT` it with `{"on": false}`.
- Env: `AUTO_MODEL_CALLS=off` starts the hub with it off.
- Argos can also block A.U.T.O on its Callers page (app `auto`).

## Training your own decision model

Every decision goes to Overseer with the problem, the layer that settled it, and the answer. Overseer also gets what happened next: Wizard's Yes or No, whether the fix worked, and whether the problem came back. That is the training data for a small house-specific `auto-decide`. Once Overseer has enough, train it, mark the release on Overseer's timeline, and point `auto-decide` at it in Argos. The share the board shows for "Decision model" should then go up.
