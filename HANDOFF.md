# Handoff: A.U.T.O

For any model or person picking this repo up without the earlier chats. Written 2026-12-24. Code and docs in this repo win over this page when they differ.

The admin-only machine auditor: a hub, one agent per machine and a USB stick. Spare Key (new PIN on a lost device) is in `sparekey/`.

## Read first
- `AGENTS.md`: layout and rules.
- `docs/sophos.md`, `docs/spare-key.md`, `docs/gateway.md`.
- Handoff share: `threads/lost-devices-and-admin-tablet.md`.

## Where things stand
- Spare Key is merged (PR 1). A PIN reset passed on an emulator, not on a real tablet yet.
- The firewall watch was tested on fakes only.

## Next steps
- Test a remote PIN reset on a real device, the next time one is set up from a factory reset: install Spare Key, make it device owner, and only then set a PIN. **Not the admin tablet:** Wizard chose to leave Spare Key off it (2026-12-24), so don't wipe it for this.
- Turn on the firewall watch with a read-only firewall account (Wizard makes it).

## Build and check
- `gofmt -w . && go test ./...`. Spare Key: `cd sparekey && ./gradlew testDebugUnitTest lintDebug`.

## Don't
- Don't set a PIN or pattern on a device before Spare Key is its owner. That blocks resets until the next wipe.
- Don't change Spare Key's signing key.
- Don't put addresses, hostnames, logins, people's names or keys in this repo. Secrets live in environment files on the servers; docs name the variable only.
- Don't deploy, restart or change live settings without Wizard's OK. Tag the running image first so there is a way back.

## The rest of the notes
The full handoff (all systems, live paths, per-topic notes, project memory) is on the homelab NAS share: `HomeLab/handoff/START-HERE.md`. It isn't in this repo because it holds private details.
