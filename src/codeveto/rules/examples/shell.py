"""Examples for the shell pack."""

from codeveto.rules.base import bad, good

EXAMPLES = {
    "shell/rm-rf-variable": [
        bad(
            "scripts/clean.sh",
            "#!/bin/bash\n"
            'STEAMROOT="$(cd "${0%/*}" && echo "$PWD")"\n'
            'rm -rf "$STEAMROOT/"*  # expect\n',
            note="If the cd fails the substitution is empty and this deletes /*.",
        ),
        bad(
            "scripts/uninstall.sh",
            "#!/bin/sh\n"
            "uninstall() {\n"
            '  local prefix="$1"\n'
            "  rm -fr ${prefix}/lib/app  # expect\n"
            '  sudo rm --recursive --force "${prefix}/share/app"  # expect\n'
            "}\n",
            note="A function argument can be empty; every spelling of the flags counts.",
        ),
        bad(
            "Dockerfile",
            "FROM debian:12.5\n"
            "ARG CACHE_DIR\n"
            "RUN apt-get update \\\n"
            "    && rm -rf $CACHE_DIR/*  # expect\n"
            "USER nobody\n",
            note="Dockerfile RUN commands are shell too; an ARG without a default is empty.",
        ),
        good(
            "scripts/clean.sh",
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'BUILD_DIR="${1:?usage: clean.sh DIR}"\n'
            'rm -rf "$BUILD_DIR/"*\n'
            'rm -rf "${OUT_DIR:?}/cache"\n'
            "tmp=$(mktemp -d)\n"
            "trap 'rm -rf \"$tmp\"' EXIT\n"
            'rm -rf "$tmp/stage"\n',
            note="set -u, ${VAR:?} and mktemp all rule out an empty value.",
        ),
        good(
            "scripts/reset.sh",
            "#!/bin/sh\n"
            "DIST=dist\n"
            'rm -rf "$DIST/"*\n'
            'rm -rf "$workdir"\n'
            'rm -rf ./build /var/lib/apt/lists/*\n'
            '[ -n "$CACHE" ] && rm -rf "$CACHE/tmp"\n'
            'echo "never run rm -rf $HOME/ by hand"  # rm -rf $X/\n'
            'rm -rf "$HOME/.cache/app"\n',
            note="A literal assignment, a bare operand, constant paths, a -n check, text in "
            "strings and comments, and HOME are fine.",
        ),
    ],
    "shell/curl-pipe-shell": [
        bad(
            "install.sh",
            "#!/bin/sh\n"
            "curl -fsSL https://get.example.com/install.sh | sh  # expect\n",
        ),
        bad(
            "scripts/bootstrap.sh",
            "#!/bin/bash\n"
            'wget -qO- "$INSTALLER_URL" | \\\n'
            "  sudo bash -s -- --yes\n"
            "bash <(curl -s http://example.com/setup.sh)\n"
            'sh -c "$(curl -fsSL https://example.com/tool.sh)"\n',
            expect=[
                ("scripts/bootstrap.sh", 2, "new"),
                ("scripts/bootstrap.sh", 4, "new"),
                ("scripts/bootstrap.sh", 5, "new"),
            ],
            note="A variable URL into sudo (reported at the download, line 2), plain HTTP "
            "through process substitution, and sh -c over a command substitution.",
        ),
        good(
            "install.sh",
            "#!/bin/sh\n"
            "set -eu\n"
            "curl -fsSLo install.sh https://get.example.com/install.sh\n"
            'echo "${INSTALL_SHA256}  install.sh" | sha256sum -c -\n'
            "sh install.sh\n",
            note="Download, verify, then run.",
        ),
        good(
            "scripts/keys.sh",
            "#!/bin/sh\n"
            "curl -fsSL https://example.com/key.gpg | sudo tee /etc/apt/keyrings/example.gpg\n"
            "curl -s https://api.example.com/v1/status | jq .state\n"
            "# never: curl https://x | sh\n",
            note="Piping into tee or jq does not run the download.",
        ),
    ],
    "shell/eval": [
        bad(
            "scripts/run.sh",
            "#!/bin/sh\n"
            'cmd="deploy --target $1"\n'
            'eval "$cmd"  # expect\n',
        ),
        bad(
            "scripts/vars.sh",
            "#!/bin/bash\n"
            "for kv in \"$@\"; do\n"
            "  eval export \"${kv}\"  # expect\n"
            "done\n",
            note="Arguments become code: a=1;rm x runs the rm.",
        ),
        good(
            "scripts/env.sh",
            "#!/bin/bash\n"
            'eval "$(ssh-agent -s)"\n'
            'eval "$(direnv hook bash)"\n',
            note="Evaluating the fixed output of a known tool is the usual idiom.",
        ),
        good(
            "scripts/run.sh",
            "#!/bin/sh\n"
            'echo "do not eval $1"\n'
            "# eval \"$cmd\" was replaced\n"
            'deploy --target "$1"\n',
        ),
    ],
}
