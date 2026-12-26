#!/bin/bash
# Replay one SSH sign-in log through CrowdSec with no network, and copy out the database its alerts went to.
#
#     bash crowdsec.sh /path/to/logs auth-all.log crowdsec.db
#
# The image holds the Linux collection, with its SSH parsers and scenarios. At start it also tries to download two
# parsers for container logs, and with no network that stops it, so this runs the image's own start script without
# those two lines. A replay ends with "crowdsec shutdown" in the log, but the local API keeps the container up, so
# this stops it then, which closes the database cleanly.
set -euo pipefail
dir="$1"
log="$2"
out="$3"
image="crowdsecurity/crowdsec:v1.8.3@sha256:37c8e8120838a18e1e27e1cd175764018143121972f3934ae801129fcc3c3c42"
name="ssh-compare-crowdsec"
docker rm -f "$name" >/dev/null 2>&1 || true
docker run -d --name "$name" --network none --memory 1g --cpus 1 \
  -e DISABLE_ONLINE_API=true -e CROWDSEC_BYPASS_DB_VOLUME_CHECK=true \
  -e DSN="file:///logs/$log" -e TYPE=syslog \
  -v "$dir:/logs:ro" \
  --entrypoint bash "$image" \
  -c "sed -e '/parsers install crowdsecurity\/docker-logs/d' -e '/parsers install crowdsecurity\/cri-logs/d' \
      /docker_start.sh > /tmp/start.sh && exec bash /tmp/start.sh" >/dev/null
for _ in $(seq 1 360); do
  if docker logs "$name" 2>&1 | grep -q "crowdsec shutdown"; then
    break
  fi
  sleep 5
done
docker stop -t 20 "$name" >/dev/null
docker cp "$name:/var/lib/crowdsec/data/crowdsec.db" "$out"
docker rm "$name" >/dev/null
