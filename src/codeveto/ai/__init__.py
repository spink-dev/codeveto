"""The optional AI pass (SPEC 9): packets, providers, verification, budgets, report policy.

Deterministic rules stay the verdict's backbone; the AI pass only adds
findings that survive :mod:`codeveto.ai.verify`, each anchored to a changed
line by an exact quote. Repository text reaches a model only inside packets
(:mod:`codeveto.ai.packets`), as JSON data in the user turn, never in the
fixed system prompt (:mod:`codeveto.ai.prompt`).

- :mod:`codeveto.ai.packets`: line objects, context, 24 KiB packets, secret
  redaction, sensitive-path exclusion, risk ordering, ``packet_id``/``run_id``.
- :mod:`codeveto.ai.verify`: strict parsing and every rejection reason.
- :mod:`codeveto.ai.providers`: ``claude`` and ``openai`` adapters (optional
  SDKs imported lazily inside them).
- :mod:`codeveto.ai.runner`: budgets, deadline and bounded concurrency.
- :mod:`codeveto.ai.policy`: the report ``ai`` section, AI findings and the
  verdict policy (``blocking``, ``required``, ``--ai-optional``).
- :mod:`codeveto.ai.harness`: ``codeveto packets`` / ``codeveto verify`` as
  library functions (also used by the MCP server).
"""
