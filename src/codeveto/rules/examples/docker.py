"""Examples for the docker pack."""

from codeveto.rules.base import bad, good

# Secret-shaped values are assembled from fragments, never written whole.
DB_PASSWORD = "hunter" + "2-" + "prod-7731"
NPM_TOKEN = "npm" + "_" + "k3Yv9TqZ" + "x81LmWq0"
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
        good(
            "Dockerfile",
            "FROM node:22.11-slim\n"
            "ARG NPM_TOKEN\n"
            "ENV API_KEY=${API_KEY} DB_PASSWORD=\n"
            "ENV DB_PASSWORD_FILE=/run/secrets/db PASSWORD_MIN_LENGTH=12\n"
            "ENV GPG_KEY=A035C8C19219BA821ECEA86B64E628F8D684696D\n"
            "RUN --mount=type=secret,id=npm npm ci\n"
            "USER node\n",
            note="No default, references, empty values, *_FILE paths, a non-secret name and "
            "a public key fingerprint (GPG_KEY) are fine.",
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
        good(
            "Dockerfile",
            "ARG BASE=python:3.13-slim\n"
            "FROM golang:1.23.4 AS build\n"
            "FROM ${BASE} AS runtime\n"
            "FROM build AS test\n"
            "FROM scratch\n"
            "COPY --from=build /out/app /app\n"
            "USER 65532\n",
            note="Version tags, ARG-built names, earlier stages and scratch.",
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
        good(
            "Dockerfile",
            "FROM golang:1.23.4 AS build\n"
            "RUN go build -o /out/app ./cmd/app\n"
            "FROM gcr.io/distroless/static-debian12:nonroot\n"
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
}
