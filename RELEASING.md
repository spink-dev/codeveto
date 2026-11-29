# Releasing CodeVeto

Releases are cut by pushing a `vX.Y.Z` tag. `.github/workflows/release.yml` then
builds, tests, publishes to PyPI, creates the GitHub release, moves the `vX.Y`
minor tag and redeploys the website. Nothing is built or uploaded by hand.

## Cutting a release

1. On a branch, set `__version__ = "X.Y.Z"` in `src/codeveto/__init__.py`.
   (The Action runs from its own source at the commit a workflow pins, so
   `action.yml` has no version to bump.)
2. In `CHANGELOG.md`, move the `## [Unreleased]` entries into a new section
   `## [X.Y.Z] - YYYY-MM-DD` (today's date, UTC) and leave `## [Unreleased]`
   empty above it.
3. Check locally:

   ```sh
   uv run python scripts/release_notes.py --tag vX.Y.Z --check-only
   uv run pytest -q
   ```

4. Merge the branch to `main`.
5. Tag the merge commit on `main` and push the tag:

   ```sh
   git switch main && git pull --ff-only
   git tag -a vX.Y.Z -m "CodeVeto X.Y.Z"
   git push origin vX.Y.Z
   ```

6. In the Actions run, approve the `pypi` environment deployment once `build`
   and `test` are green. `github-release`, `move-tag` and `site` follow.
7. Once the release is on PyPI, on a branch, update the version samples in the
   docs (`site/src/content/docs/*.md`, `README.md`) and regenerate the setup
   examples, which pin the release:
   - in `tests/test_examples_setups.py`, set `VERSION`, `ACTION_SHA` (the
     commit `vX.Y.Z` points to) and `WHEEL_HASH` (the wheel's `sha256` on
     PyPI);
   - rewrite `examples/setups/ci/*.yml` (header comment, then the output of
     `codeveto init github --action-sha <commit>` and `codeveto init forgejo`
     from the released CodeVeto) and `examples/setups/git-hooks/*` (what
     `codeveto hook install` writes, with the interpreter replaced by
     `/absolute/path/to/python`);
   - `uv run pytest tests/test_examples_setups.py -q` must pass.

The `build` job fails, and nothing is published, if the tag is not
`v<major>.<minor>.<patch>`, does not equal `v` + `__version__`, is not on
`main`, has no non-empty CHANGELOG section, or `action.yml` is missing or uses
an action not pinned to a full commit SHA.

If a run fails after PyPI accepted the upload, do not retag: PyPI never
accepts the same version twice. Re-run the failed jobs of the same run;
`github-release` re-uploads assets to an existing release and `move-tag` is
idempotent. If the build itself was wrong, release `X.Y.(Z+1)`.

## One-time setup

### PyPI trusted publisher

On pypi.org, Account settings > Publishing > Add a new pending publisher
(GitHub):

| Field | Value |
| --- | --- |
| PyPI project name | `codeveto` |
| Owner | `spink-dev` |
| Repository name | `codeveto` |
| Workflow name | `release.yml` |
| Environment name | `pypi` |

The first successful publish turns the pending publisher into the project's
trusted publisher. No API token is stored anywhere.

### GitHub environment `pypi`

Settings > Environments > New environment `pypi`:

- Required reviewers: the maintainers (enable "Prevent self-review" when
  there is more than one).
- Deployment branches and tags: "Selected branches and tags", add a tag rule
  `v*.*.*`. No branch rule.

`publish-pypi` is the only job with `id-token: write` and the only job in this
environment.

### Tag ruleset

Settings > Rules > Rulesets > New tag ruleset `release tags`:

- Enforcement: Active.
- Target tags: include `v*.*.*`.
- Rules: Restrict creations, Restrict updates, Restrict deletions.
- Bypass list: Repository admin role and Maintain role (the maintainers).

This keeps release tags, and therefore releases, in maintainer hands.

The `move-tag` job updates `vX.Y` with the workflow's `GITHUB_TOKEN`, which
acts as the GitHub Actions app, not as a maintainer. `vX.Y` does not match
`v*.*.*`, so the ruleset above does not block it. To protect the minor tags as
well, pick one:

- If the bypass list offers the "GitHub Actions" app, add a second ruleset
  targeting `v*` (exclude `v*.*.*`) with Restrict creations, updates and
  deletions, and bypass for the maintainer roles plus the GitHub Actions app.
- Otherwise add that second ruleset with Restrict deletions only. Creations
  and updates must stay allowed for `move-tag` to work; the job only ever moves
  `vX.Y` forward to a commit that carries a higher `vX.Y.Z`.

Never put `v*` in a single ruleset that restricts updates without the
GitHub Actions app in its bypass list: `move-tag` fails on every release.

### Website deploy hook

In Vercel, Project > Settings > Git > Deploy Hooks, create a hook for `main`.
Store its URL as the repository secret `VERCEL_DEPLOY_HOOK` (Settings >
Secrets and variables > Actions). Without it the `site` job logs a notice and
succeeds.

### Dry run

Actions > Release > Run workflow (on `main` or a branch). On
`workflow_dispatch` only `build` and `test` run, for `v` + `__version__`:
the release notes check is reported as a warning instead of failing, the
`main` ancestry check is skipped, and every publish, release, tag and site job
is skipped. Run it once after the setup above and before the first tag.
