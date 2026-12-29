#!/bin/sh
# Copyright 2026 The Trustcore Authors
# SPDX-License-Identifier: Apache-2.0
#
# Runs Trustcore Open beside an Ollama setup that is already working. It does
# not change your Ollama or Open WebUI containers. See docs/ollama.md.
#
#   sh setup.sh              Open WebUI runs in a container named open-webui
#   sh setup.sh NAME         it runs in a container with another name
#   sh setup.sh --host       it is installed on this Linux machine, without Docker
#   sh setup.sh --none       no Open WebUI; you will use a client over stdio
#
# What it does:
#   1. makes the folders drafts and for-students next to this file
#   2. makes a Docker volume, trustcore-state, with a new signing key and the
#      configuration in config.json
#   3. starts one container, trustcore, as your own account
#
# Run it again after you update Open WebUI. The key, the log and your files
# are kept.
set -eu
cd "$(dirname "$0")"

image=${TRUSTCORE_IMAGE:-ghcr.io/bazylhorsey/trustcore-open:latest}
fail() { printf '%s\n' "$*" >&2; exit 1; }

beside=${1:-open-webui}
case "$beside" in
  -h|--help) sed -n '5,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  --host) network=host ;;
  --none) network=none ;;
  -*) fail "Unknown option $beside. Try: sh setup.sh --help" ;;
  *) network="container:$beside" ;;
esac

docker info >/dev/null 2>&1 || fail "Docker is not running, or this account may not use it."
if [ "$network" = "container:$beside" ] &&
   [ "$(docker inspect -f '{{.State.Running}}' "$beside" 2>/dev/null)" != true ]; then
  echo "No running container is named \"$beside\". These are running:" >&2
  docker ps --format '  {{.Names}}  ({{.Image}})' >&2
  fail "Run this again with the name of your Open WebUI container: sh setup.sh NAME"
fi
if docker inspect trustcore >/dev/null 2>&1 &&
   [ "$(docker inspect -f '{{index .Config.Labels "trustcore.setup"}}' trustcore)" != ollama ]; then
  fail "A container named trustcore already exists, and this script did not make it.
Remove it with \"docker rm -f trustcore\" (its volume is kept), then run this again."
fi

# The service runs as you, so what the assistant writes is yours to open.
uid=${SUDO_UID:-$(id -u)}
gid=${SUDO_GID:-$(id -g)}
mkdir -p handouts drafts for-students
[ "$(id -u)" != 0 ] || chown "$uid:$gid" handouts drafts for-students

origin=${TRUSTCORE_ORIGIN:-$(hostname)/activity}
docker volume create trustcore-state >/dev/null
sed "s|\"ORIGIN\"|\"$origin\"|" config.json |
docker run --rm -i --network none --user 0:0 -v trustcore-state:/var/lib/trustcore "$image" sh -c '
  set -e; cd /var/lib/trustcore
  if [ ! -f signing.key ]; then
    trustcore-broker init --origin "$1" >/dev/null
    cat > config.json
  fi
  chown -R "$2" .' sh "$origin" "$uid:$gid"

docker rm -f trustcore >/dev/null 2>&1 || true
docker run -d --name trustcore --label trustcore.setup=ollama --restart unless-stopped \
  --network "$network" --user "$uid:$gid" \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true \
  -v trustcore-state:/var/lib/trustcore \
  -v "$PWD/handouts:/data/handouts:ro" \
  -v "$PWD/drafts:/data/drafts" \
  -v "$PWD/for-students:/outbound/for-students" \
  "$image" serve >/dev/null

tries=0
until docker exec trustcore trustcore-broker status >/dev/null 2>&1; do
  tries=$((tries + 1))
  if [ "$tries" -ge 10 ]; then
    docker logs --tail 5 trustcore >&2
    fail "Trustcore did not start. Its last messages are above."
  fi
  sleep 1
done

echo "Trustcore is running. Nothing is open to the assistant yet."
echo
if [ "$network" = none ]; then
  echo "Start your MCP client with this command as the server:"
  echo "  docker exec -i trustcore trustcore-broker mcp-stdio"
else
  echo "In Open WebUI, as an administrator: Settings, Integrations, Connectors, +, MCP"
  echo "  Name     Trustcore"
  echo "  URL      http://127.0.0.1:8765/mcp"
  echo "  Auth     Bearer"
  echo "  API Key  $(docker exec trustcore cat /var/lib/trustcore/mcp.token)"
fi
echo
echo "Then open the folders for an hour:"
echo "  docker exec trustcore trustcore-broker grant --read handouts --read drafts \\"
echo "      --write drafts --export for-students --why \"Trying it out\""
