#!/bin/bash
# Runs nginx, Caddy, Traefik, and Envoy in front of the Oluso sidecar, with the configs from docs/adapters.md, and
# checks each one end to end: allow, block, the puzzle for a browser and for an API client, a solved pass, a firm
# challenge, and a client that spoofs the proxy's own headers. Envoy sends the body too, so there it also checks a
# body. Needs Docker; everything it starts is removed.
#   scripts/proxy-check/run.sh             (DOCKER="sudo docker" scripts/proxy-check/run.sh where needed)
set -u
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd); NET=oluso-proxy-check
DOCKER=${DOCKER:-docker}
# Pinned by digest. To update one, pull its tag and copy the new digest from docker images --digests.
PYTHON=python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
NGINX=nginx:1.28-alpine@sha256:a8b39bd9cf0f83869a2162827a0caf6137ddf759d50a171451b335cecc87d236
CADDY=caddy:2@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7
TRAEFIK=traefik:v3@sha256:1b619d8d1a5b81c0669c88bb131d09e8fbf578f5105e6d4bc516121ef7db0a09
ENVOY=envoyproxy/envoy:v1.40.2@sha256:8de97e654644827d62afdbf7e1d3dc9fee01a8690d410dd1c63a30dc6b6cecbb
cleanup() {
  for c in op-nginx op-caddy op-traefik op-envoy op-side-nginx op-side-caddy op-side-traefik op-side-envoy op-app; do $DOCKER rm -f -v $c >/dev/null 2>&1; done
  $DOCKER network rm $NET >/dev/null 2>&1
}
trap cleanup EXIT
$DOCKER network create --subnet 172.30.99.0/24 $NET >/dev/null
$DOCKER run -d --rm --name op-app --network $NET --ip 172.30.99.30 -v "$HERE/site:/site:ro" $PYTHON python -m http.server 8000 --directory /site >/dev/null
for pair in nginx:20 caddy:21 traefik:22 envoy:23; do n=${pair%%:*}; ip=${pair##*:}
  $DOCKER run -d --rm --name op-side-$n --network $NET --ip 172.30.99.$ip -e PYTHONDONTWRITEBYTECODE=1 -v "$ROOT:/src:ro" -v "$HERE/cfg:/cfg:ro" -w /src $PYTHON python -m oluso.contrib.forward_auth --settings /cfg/sidecar-$n.json --host 0.0.0.0 --port 9180 >/dev/null
done
$DOCKER run -d --rm --name op-nginx --network $NET --ip 172.30.99.10 -p 127.0.0.1:18091:80 -v "$HERE/cfg/nginx.conf:/etc/nginx/nginx.conf:ro" $NGINX >/dev/null
$DOCKER run -d --rm --name op-caddy --network $NET --ip 172.30.99.11 -p 127.0.0.1:18092:80 -v "$HERE/cfg/Caddyfile:/etc/caddy/Caddyfile:ro" $CADDY >/dev/null
$DOCKER run -d --rm --name op-traefik --network $NET --ip 172.30.99.12 -p 127.0.0.1:18093:80 -v "$HERE/cfg/traefik.yml:/etc/traefik/dynamic.yml:ro" $TRAEFIK --entrypoints.web.address=:80 --providers.file.filename=/etc/traefik/dynamic.yml >/dev/null
$DOCKER run -d --rm --name op-envoy --network $NET --ip 172.30.99.13 -p 127.0.0.1:18094:8080 -v "$HERE/cfg/envoy.yaml:/etc/envoy/envoy.yaml:ro" $ENVOY >/dev/null
status=0
for pair in nginx:18091 caddy:18092 traefik:18093 envoy:18094; do python3 "$HERE/client.py" ${pair##*:} ${pair%%:*} || status=1; done
for n in nginx caddy traefik envoy; do echo "$n sidecar saw: $($DOCKER logs op-side-$n 2>&1 | grep -oE '"(ip|host)":"[^"]*"' | sort | uniq -c | tr '\n' ' ')"; done
exit $status
