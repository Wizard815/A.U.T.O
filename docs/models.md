# Models

A.U.T.O asks Argos for three names. Pick the real models behind them in Argos, local or cloud.

| Name | What it does | Pick |
|---|---|---|
| `auto-decide` | one JSON answer per *new* problem: ok, watch, fix (from the list) or escalate | small and fast, with JSON mode; a 1-4B instruct model is plenty |
| `auto-chat` | only escalated problems: reads logs and history, explains, offers a fix | the best tool-calling model you have |
| `auto-fallback` | used when `auto-chat` doesn't answer | anything that does tool calls |

`AUTO_MIN_CONFIDENCE` (default 0.6): a decision below it goes to the chat model.

When the decision model doesn't answer, the problem goes to the chat model. When neither answers, the problem stays on the page and you get a notice. A.U.T.O never guesses a fix without a model.

## Training your own decision model

Every decision goes to Overseer with the problem, the layer that settled it, and the answer. Overseer also gets what happened next: Wizard's Yes or No, whether the fix worked, and whether the problem came back. That is the training data for a small house-specific `auto-decide`. Once Overseer has enough, train it, mark the release on Overseer's timeline, and point `auto-decide` at it in Argos. The share the board shows for "Decision model" should then go up.
