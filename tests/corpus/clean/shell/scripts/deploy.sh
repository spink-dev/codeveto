#!/usr/bin/env bash
# Deploy the static site from the build directory.
set -o pipefail

target="${1:?usage: deploy.sh TARGET_DIR}"
stage_dir="$(mktemp -d)"
trap 'rm -rf "$stage_dir"' EXIT

cd "$DEPLOY_ROOT" || exit 1
rm -rf ./*

find "${CACHE_DIR:?}/" -mindepth 1 -mtime +7 -delete
find "$stage_dir" -name '*.tmp' -delete

for host in $DEPLOY_HOSTS; do
  sh -c 'rsync -a "$1/" "$2:$3"' sh "$stage_dir" "$host" "$target"
done

bash -c "cd $HOME && ls"
curl -fsSL https://status.example.org/api/v2/status.json | jq -r .status.description
