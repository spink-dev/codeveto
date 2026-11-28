#!/bin/sh
# Provision a build host: tools, known hosts and a private work directory.
set -eu

umask 027
install -d -m 0750 /srv/build
curl -fsSL https://downloads.example.com/tool.tgz -o /tmp/tool.tgz
curl -fsk https://localhost:8443/healthz
ssh-keyscan -t ed25519 git.example.com >> "$HOME/.ssh/known_hosts"
ssh -o StrictHostKeyChecking=accept-new deploy@build.example.com uptime
chmod 0755 /srv/build/bin/tool
chmod g+w /srv/build/cache
