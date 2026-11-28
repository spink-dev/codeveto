"""Developer helpers: a debug server hook and an interactive shell."""

from __future__ import annotations

import code
import os

from django.conf import settings
from django.core.exceptions import PermissionDenied
from django.http import Http404


def maybe_wait_for_debugger() -> None:
    if os.environ.get("DEBUGPY_PORT"):
        import debugpy

        debugpy.listen(("127.0.0.1", int(os.environ["DEBUGPY_PORT"])))


def shell(namespace: dict[str, object]) -> None:
    if settings.DEBUG:
        code.interact(local=namespace)


def require_staff(user) -> None:
    if not user.is_staff:
        raise PermissionDenied("staff only")


def get_or_404(items: dict[int, object], key: int) -> object:
    try:
        return items[key]
    except KeyError:
        raise Http404(f"item {key}") from None
