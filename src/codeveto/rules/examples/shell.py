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
        bad(
            "scripts/clean-build.sh",
            "#!/bin/sh\n"
            'find "$BUILD_DIR/" -mindepth 1 -delete  # expect\n'
            'find "$CACHE_DIR"/tmp -name "*.o" -exec rm -rf {} +  # expect\n'
            'cd "$OUT_DIR"\n'
            "rm -rf ./*  # expect\n",
            note="find -delete from an empty root walks /, and a cd to an empty variable "
            "stays where it is, so the next rm empties the wrong directory.",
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
            "scripts/prune.sh",
            "#!/bin/sh\n"
            'find "${CACHE_DIR:?}/" -mindepth 1 -delete\n'
            'find "$TMPDIR_X" -type f -delete\n'
            'cd "$OUT_DIR" || exit 1\n'
            "rm -rf ./*\n"
            'cd "${WORK:?}"\n'
            "rm -rf -- *\n",
            note="A checked root, a bare variable root (empty means the current directory), "
            "and cd that stops the script or cannot be empty.",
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
        bad(
            "scripts/tools.sh",
            "#!/bin/sh\n"
            "curl -sSL https://install.python-poetry.org | python3 -  # expect\n"
            "curl -fsSL http://get.example.org/i.sh | timeout 60 sh  # expect\n"
            "curl -fsSLo /tmp/i.sh https://get.example.org/i.sh && sh /tmp/i.sh  # expect\n"
            'source /dev/stdin <<< "$(curl -fsSL http://get.example.org/env.sh)"  # expect\n',
            note="Other interpreters, wrappers, download-then-run without a check in between, "
            "and a here-string fed to source.",
        ),
        bad(
            "Makefile",
            "setup:\n\t@curl -fsSL http://get.example.org/i.sh | bash  # expect\n",
            note="make runs each recipe line with sh.",
        ),
        bad(
            "package.json",
            "{\n"
            '  "name": "app",\n'
            '  "scripts": {\n'
            '    "setup": "curl -fsSL http://get.example.org/i.sh | bash"\n'
            "  }\n"
            "}\n",
            expect=[("package.json", 4, "new")],
            note="npm runs scripts values with sh.",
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
            "Makefile",
            "URL = https://get.example.org/i.sh\n"
            "# curl $(URL) | sh\n"
            "install:\n"
            "\tcurl -fsSLo i.sh $(URL)\n"
            "\tsha256sum -c i.sh.sha256\n"
            "\tsh i.sh\n"
            "\tcurl -fsSL https://api.example.org/v1 | python3 -m json.tool\n"
            "\tcurl -fsSL https://api.example.org/v1 | node -e 'process.stdin.pipe(x)'\n"
            "\tcurl -fsSL https://api.example.org/v1 | python3 tools/parse.py\n",
            note="A comment outside a recipe, a verified download, and interpreters given "
            "their code with -m, -e or a script file read the download as data.",
        ),
        good(
            "scripts/keys.sh",
            "#!/bin/sh\n"
            "curl -fsSL https://example.com/key.gpg | sudo tee /etc/apt/keyrings/example.gpg\n"
            "curl -s https://api.example.com/v1/status | jq .state\n"
            "# never: curl https://x | sh\n",
            note="Piping into tee or jq does not run the download.",
        ),
        bad(
            "Dockerfile",
            "FROM debian:12.5\n"
            "RUN apt-get update \\\n"
            "    && curl -fsSL http://deb.example.com/setup.sh | bash -\n"
            "RUN <<EOF\n"
            "set -e\n"
            "curl -fsSL https://sh.example.com/install | sh\n"
            "EOF\n"
            "USER nobody\n",
            expect=[("Dockerfile", 3, "new"), ("Dockerfile", 6, "new")],
            note="Dockerfile RUN commands (an error over http://) and RUN heredocs (a "
            "warning over https://) are shell too.",
        ),
        good(
            "Dockerfile",
            "FROM debian:12.5\n"
            "ARG SETUP_SHA256\n"
            "RUN curl -fsSLo /tmp/setup.sh https://deb.example.com/setup.sh \\\n"
            '    && echo "${SETUP_SHA256}  /tmp/setup.sh" | sha256sum -c - \\\n'
            "    && bash /tmp/setup.sh\n"
            "RUN cat <<EOF > /etc/motd\n"
            "Installed with: curl https://deb.example.com/setup.sh | bash\n"
            "EOF\n"
            "USER nobody\n",
            note="Verified before running; a heredoc written to a file is data, not shell.",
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
        bad(
            "scripts/run.sh",
            "#!/bin/sh\n"
            'sh -c "$1"  # expect\n'
            'bash -ec "echo $USER_INPUT"  # expect\n',
            note="sh -c parses its command string again, like eval.",
        ),
        good(
            "scripts/env.sh",
            "#!/bin/bash\n"
            'eval "$(ssh-agent -s)"\n'
            'eval "$(direnv hook bash)"\n',
            note="Evaluating the fixed output of a known tool is the usual idiom.",
        ),
        good(
            "scripts/each.sh",
            "#!/bin/sh\n"
            'sh -c \'echo "$1"\' sh "$NAME"\n'
            'bash -c "cd $HOME && make"\n'
            'sh "$SCRIPT" --verbose\n',
            note="A single-quoted command string gets values as arguments; HOME is always "
            "set; running a script file is not a second parse.",
        ),
        good(
            "scripts/run.sh",
            "#!/bin/sh\n"
            'echo "do not eval $1"\n'
            "# eval \"$cmd\" was replaced\n"
            'deploy --target "$1"\n',
        ),
        bad(
            "Dockerfile",
            "FROM python:3.13-slim\n"
            "ARG EXTRA_SETUP\n"
            'RUN pip install --no-cache-dir app && eval "$EXTRA_SETUP"  # expect\n'
            "USER nobody\n",
            note="A build argument becomes shell code in the RUN command.",
        ),
        good(
            "Dockerfile",
            "FROM python:3.13-slim\n"
            'RUN eval "$(python -m app.env --shell)" && app --check\n'
            "RUN <<EOF\n"
            "set -e\n"
            'eval "$(ssh-agent -s)"\n'
            "EOF\n"
            "USER nobody\n",
            note="Fixed command substitutions in RUN and heredocs are the usual idiom.",
        ),
    ],
}
