#!/bin/bash
set -Eeuo pipefail

SCRIPT_DIR="$( cd "$( dirname "$0" )" && pwd )"
REPO_DIR="$(readlink -f "$SCRIPT_DIR/../")"
APP_DIR="$(readlink -f "$SCRIPT_DIR/../../")"

cd "$REPO_DIR"
git pull

head="$(git rev-parse --short HEAD)"
last_deploy="$(cat "${APP_DIR}/last_deploy")"

if [[ $head == "$last_deploy" ]]; then
  # No changes since last deploy. Early exit.
  echo "No changes since last deploy."
  exit 0
fi

container_tag="sertifikatsok"

podman build \
  --build-arg SERTIFIKATSOK_VERSION="${head}" \
  -t "${container_tag}" \
  "$REPO_DIR"

systemctl --user restart sertifikatsok

echo "$head" > "${APP_DIR}/last_deploy"
