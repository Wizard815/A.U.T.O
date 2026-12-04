#!/usr/bin/env bash
# A.U.T.O in one container: the Docker gate (root, holds the socket), then the
# hub as the unprivileged user auto, which runs the Unraid agent itself
# (AUTO_LOCAL_AGENT). The hub and agent reach Docker only through the gate.
# Other commands (passwd, code) run straight through as auto.
set -u
if [[ "$(id -u)" != 0 ]]; then exec /auto "$@"; fi
# Folders from older versions were made by root.
chown -R auto:auto /data ${AUTO_AGENT_STATE:+"$AUTO_AGENT_STATE"} 2>/dev/null
if [[ "${1:-serve}" != serve ]]; then exec su-exec auto /auto "$@"; fi

pids=()
if [[ -S "${AUTO_GATE_SOCKET:-/var/run/docker.sock}" ]]; then
  /auto dockergate &
  pids+=($!)
  export AUTO_AGENT_DOCKER="${AUTO_AGENT_DOCKER:-tcp://127.0.0.1:2375}"
fi
su-exec auto /auto "$@" &
pids+=($!)
trap 'kill -TERM "${pids[@]}" 2>/dev/null' TERM INT
wait -n "${pids[@]}"
code=$?
kill -TERM "${pids[@]}" 2>/dev/null
wait
exit "$code"
