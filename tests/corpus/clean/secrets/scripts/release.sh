#!/usr/bin/env bash
set -euo pipefail

: "${GITHUB_TOKEN:?GITHUB_TOKEN is required}"
: "${PYPI_TOKEN:?PYPI_TOKEN is required}"

export AWS_SECRET_ACCESS_KEY="$(vault kv get -field=secret_key secret/ci/aws)"
export NODE_AUTH_TOKEN="${NPM_TOKEN}"

git clone "https://x-access-token:${GITHUB_TOKEN}@github.com/acme/shop.git" build
curl --fail -u "deploy:${DEPLOY_PASSWORD}" https://artifacts.acme.io/upload -T dist/shop.tar.gz
twine upload --username __token__ --password "$PYPI_TOKEN" dist/*
password_file="$HOME/.config/acme/password"
token=$(cat "$password_file")
echo "uploaded with token of length ${#token}"
