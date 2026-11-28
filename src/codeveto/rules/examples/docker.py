"""Examples for the docker pack."""

from codeveto.rules.base import bad, good

# Secret-shaped values are assembled from fragments, never written whole.
DB_PASSWORD = "hunter" + "2-" + "prod-7731"
NPM_TOKEN = "npm" + "_" + "k3Yv9TqZ" + "x81LmWq0"
PG_PASSWORD = "S3cret" + "PgPass" + "-41"
RAILS_KEY = "8f2c9a1b" + "7e4d6f30" + "a9c2b1e7" + "d4f6a3c9"
CHECKSUM = "sha256:" + "24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2945d1036d1dc68d"

EXAMPLES = {
    "docker/secret-in-env": [
        bad(
            "Dockerfile",
            "FROM node:22.11-slim\n"
            f"ARG NPM_TOKEN={NPM_TOKEN}  # expect\n"
            "RUN npm ci\n"
            "USER node\n",
            note="ARG defaults are kept in the image history.",
        ),
        bad(
            "deploy/Containerfile",
            "FROM postgres:17.2\n"
            "ENV POSTGRES_DB=app \\\n"
            f'    POSTGRES_PASSWORD="{DB_PASSWORD}"  # expect\n'
            "ENV DJANGO_SECRET_KEY " + "dj" + "-insecure-" + "9f2kq" + "  # expect\n"
            "USER postgres\n",
            note="Both ENV forms, inside a continuation and the legacy space form.",
        ),
        bad(
            "Dockerfile",
            "FROM ruby:3.3.6\n"
            f"ENV PGPASSWORD={PG_PASSWORD}  # expect\n"
            f"ENV SECRET_KEY_BASE={RAILS_KEY}  # expect\n"
            "USER app\n",
            note="Names that hold a secret without ending in _PASSWORD or _KEY.",
        ),
        bad(
            "Dockerfile",
            "FROM node:22.11-slim\n"
            "ARG NPM_TOKEN  # expect\n"
            "ENV NPM_TOKEN=${NPM_TOKEN}  # expect\n"
            'RUN echo "//registry.npmjs.org/:_authToken=' + NPM_TOKEN + '" > .npmrc  # expect\n'
            "USER node\n",
            note="A build argument without a value still lands in the image history, and "
            "copying it into ENV stores it in the image config (warnings); a literal token "
            "written to .npmrc in a RUN layer is an error.",
        ),
        good(
            "Dockerfile",
            "FROM node:22.11-slim\n"
            "ARG NPM_TOKEN\n"
            "ENV API_KEY=${API_KEY} DB_PASSWORD=\n"
            "ENV DB_PASSWORD_FILE=/run/secrets/db PASSWORD_MIN_LENGTH=12\n"
            "ENV GPG_KEY=A035C8C19219BA821ECEA86B64E628F8D684696D\n"
            "ENV OAUTH_TOKEN=https://auth.example.org/oauth/token\n"
            "RUN --mount=type=secret,id=NPM_TOKEN,env=NPM_TOKEN npm ci\n"
            "USER node\n",
            note="An ARG the build only reads through a secret mount, references, empty "
            "values, *_FILE paths, a token endpoint URL, a non-secret name and a public key "
            "fingerprint (GPG_KEY) are fine.",
        ),
        good(
            "docker/dev.Dockerfile",
            "FROM postgres:17.2\n"
            "ENV POSTGRES_PASSWORD=changeme ADMIN_TOKEN=<set-at-runtime>\n"
            "ENV AUTH_SECRET=${AUTH_SECRET:-}\n"
            "USER postgres\n",
            note="Obvious placeholders are not secrets.",
        ),
    ],
    "docker/latest-tag": [
        bad(
            "Dockerfile",
            "FROM golang AS build\n"
            "RUN go build -o /out/app ./cmd/app\n"
            "FROM alpine:latest\n"
            "COPY --from=build /out/app /app\n"
            "USER nobody\n",
            expect=[("Dockerfile", 1, "new"), ("Dockerfile", 3, "new")],
            note="No tag means :latest; both stages float.",
        ),
        bad(
            "Containerfile",
            "FROM --platform=$BUILDPLATFORM registry.example.com:5000/team/base\n"
            "USER app\n",
            expect=[("Containerfile", 1, "new")],
            note="A registry port is not a tag.",
        ),
        bad(
            "Dockerfile",
            "ARG RUNTIME=node:lts-alpine  # expect\n"
            "FROM debian:stable AS tools  # expect\n"
            "FROM ${RUNTIME}\n"
            "USER node\n",
            note="lts and stable move to new releases too; a FROM built from a global ARG is "
            "read through its default and reported at the ARG.",
        ),
        good(
            "Dockerfile",
            "ARG BASE=python:3.13-slim\n"
            "FROM golang:1.23.4 AS build\n"
            "FROM ${BASE} AS runtime\n"
            "FROM build AS test\n"
            "FROM debian:stable-20241111-slim AS tools\n"
            "FROM scratch\n"
            "COPY --from=build /out/app /app\n"
            "USER 65532\n",
            note="Version tags, pinned ARG defaults, dated tags, earlier stages and scratch.",
        ),
        good(
            "Dockerfile",
            "FROM alpine@sha256:"
            + "c5b1261d6d3e43071626931fc004f70149baeba2c8ec672bd4f27761f8e1ad6b"
            + "\n"
            "USER nobody\n",
            note="A digest pins the image even without a tag.",
        ),
    ],
    "docker/root-user": [
        bad(
            "Dockerfile",
            "FROM python:3.13-slim\n"
            "COPY . /app\n"
            'CMD ["python", "/app/main.py"]\n',
            expect=[("Dockerfile", 1, "new")],
            note="A new Dockerfile without USER runs its process as root.",
        ),
        bad(
            "Dockerfile",
            "FROM python:3.13-slim\n"
            "RUN useradd --system app\n"
            "USER root  # expect\n"
            'CMD ["python", "-m", "app"]\n',
            old="FROM python:3.13-slim\n"
            "RUN useradd --system app\n"
            "USER app\n"
            'CMD ["python", "-m", "app"]\n',
            note="Switching back to root in the final stage.",
        ),
        bad(
            "Dockerfile",
            "FROM acme/base:build-nonroot-disabled\n"
            "USER 00  # expect\n"
            'CMD ["node", "x.js"]\n',
            note="UID 0 in any spelling; nonroot in the middle of a tag says nothing.",
        ),
        good(
            "Dockerfile",
            "FROM golang:1.23.4 AS build\n"
            "RUN go build -o /out/app ./cmd/app\n"
            "FROM gcr.io/distroless/static-debian12:debug-nonroot\n"
            "COPY --from=build /out/app /app\n"
            'ENTRYPOINT ["/app"]\n',
            note="Only the final stage counts, and a nonroot base image runs unprivileged.",
        ),
        good(
            "Dockerfile",
            "FROM python:3.13-slim\n"
            'CMD ["python", "-m", "app", "--debug"]\n',
            old="FROM python:3.13-slim\n" 'CMD ["python", "-m", "app"]\n',
            note="It already ran as root before the change: existing debt is not reported.",
        ),
    ],
    "docker/add-remote-url": [
        bad(
            "Dockerfile",
            "FROM debian:12.5\n"
            "ADD https://example.com/tool-1.2.tar.gz /opt/  # expect\n"
            "USER nobody\n",
        ),
        bad(
            "Dockerfile",
            "FROM debian:12.5\n"
            'ADD --chown=app:app ["http://example.com/config.json", "/etc/app/"]  # expect\n'
            "USER nobody\n",
            note="JSON form and other flags.",
        ),
        bad(
            "Dockerfile",
            "FROM alpine:3.20\n"
            "ADD git@github.com:acme/tool.git /opt/tool  # expect\n"
            "RUN curl -fsSLo /bin/tool https://example.org/tool && chmod +x /bin/tool  # expect\n"
            "USER app\n",
            note="A git source over SSH, and a binary downloaded and made executable unchecked.",
        ),
        good(
            "Dockerfile",
            "FROM debian:12.5\n"
            f"ADD --checksum={CHECKSUM} https://example.com/tool-1.2.tar.gz /opt/\n"
            "COPY https-proxy.conf /etc/\n"
            "ADD vendor.tar.gz /opt/vendor/\n"
            "USER nobody\n",
            note="A checksum pins the content; local files are fine.",
        ),
        good(
            "Dockerfile",
            "FROM debian:12.5\n"
            "RUN curl -fsSLo /tmp/tool.tgz https://example.com/tool.tgz \\\n"
            '    && echo "${TOOL_SHA256}  /tmp/tool.tgz" | sha256sum -c -\n'
            "USER nobody\n",
        ),
    ],
    "docker/copy-secret-file": [
        bad(
            "Dockerfile",
            "FROM node:22.11-slim\n"
            "COPY package.json .env.production /app/  # expect\n"
            "USER node\n",
        ),
        bad(
            "deploy/Dockerfile",
            "FROM alpine:3.20\n"
            'COPY ["id_ed25519", "/root/.ssh/id_ed25519"]  # expect\n'
            "ADD --chown=app certs/server.key /etc/tls/  # expect\n"
            "USER app\n",
            note="JSON form, ADD and a TLS private key.",
        ),
        good(
            "Dockerfile",
            "FROM node:22.11-slim AS build\n"
            "COPY .env.example /app/.env.example\n"
            "COPY id_rsa.pub /home/app/.ssh/authorized_keys\n"
            "COPY certs/ca.crt /usr/local/share/ca-certificates/\n"
            "USER node\n",
            note="Templates, public keys and certificates are not credentials.",
        ),
        good(
            "Dockerfile",
            "FROM node:22.11-slim AS build\n"
            "RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci\n"
            "FROM gcr.io/distroless/nodejs22-debian12:nonroot\n"
            "COPY --from=build /app/.env /app/.env\n",
            note="A secret mount, and a copy from a build stage rather than the context.",
        ),
    ],
}
