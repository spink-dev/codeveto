"""Publishing a review to a forge (SPEC 10.4, 10.5): ``codeveto publish github|forgejo``.

- :mod:`.http`: a small JSON-over-HTTPS client on ``urllib`` with timeouts,
  bounded retries and backoff on server errors and rate limits, no redirects,
  and errors that never contain the token.
- :mod:`.event`: the trusted workflow context (event payload, repository,
  server and API URLs) read from the runner's environment.
- :mod:`.untrusted`: the report is untrusted data: strict JSON, size cap,
  schema validation, revisions equal to the event's, verdict consistent with
  the findings.
- :mod:`.diff`: changed lines of a pull request from GitHub file patches or a
  unified diff, so findings outside the change are dropped.
- :mod:`.github`, :mod:`.forgejo`: the publishers.
- :mod:`.action`: the steps of the composite GitHub Action and the Forgejo
  workflow that are not ``review`` or ``publish`` (revision preparation and
  the final exit code).

Publishing never changes the review's exit code: every publishing problem
becomes a warning in the job summary (or on stderr without one).
"""

from __future__ import annotations

__all__ = ["PublishError"]


class PublishError(Exception):
    """Publishing could not go ahead; the message is safe to show (no token, no raw data)."""
