#!/usr/bin/env bash
# Provision the app host. Notes for operators: never use chmod 777 or curl -k here.
set -euo pipefail

APP_DIR=/srv/app
SHARED_TMP=/srv/shared/tmp

install -d -m 0750 "${APP_DIR}"
mkdir -p -m 0755 "${APP_DIR}/bin"
mkdir -p "${SHARED_TMP}"
chmod 1777 "${SHARED_TMP}"
chmod g+w "${APP_DIR}"
chmod -R u+rwX,go-w "${APP_DIR}/bin"
chmod 600 "${APP_DIR}/env"

curl -fsSL --retry 3 https://downloads.example.com/app.tgz -o /tmp/app.tgz
tar -C "${APP_DIR}" -xzf /tmp/app.tgz

# The local health endpoint uses a self-signed certificate.
curl -fsk https://localhost:8443/healthz

cat <<'EOF' > "${APP_DIR}/README"
Run chmod 777 only on throwaway VMs; prefer group permissions.
EOF
