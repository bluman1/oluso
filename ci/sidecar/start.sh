#!/bin/bash
# Starts the Python sidecar on 127.0.0.1:9180 with ci/sidecar/policy.json, and returns once it listens. It keeps
# running after this script ends. The secret lasts as long as the job.
#   ci/sidecar/start.sh LOG
set -euo pipefail
cd "$(dirname "$0")/../.."
log=${1:?name a log file}
OLUSO_CHALLENGE_SECRET=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
export OLUSO_CHALLENGE_SECRET
nohup python3 -m oluso.contrib.forward_auth --settings ci/sidecar/settings.json --port 9180 > "$log" 2>&1 &
for _ in $(seq 100); do
  if (exec 3<> /dev/tcp/127.0.0.1/9180) 2> /dev/null; then exit 0; fi
  sleep 0.2
done
echo "the sidecar didn't start:" >&2
cat "$log" >&2
exit 1
