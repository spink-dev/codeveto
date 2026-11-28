"""Rule packs and their discovery (SPEC 5.3, 6); the rule API lives in ``codeveto.rules.base``.

Every module ``codeveto/rules/<pack>.py`` is a pack: importing it registers
its rules into :data:`codeveto.rules.base.REGISTRY`. :func:`load_rules` finds
the packs by listing this package's directory, so adding a pack never edits a
shared file. ``base.py``, private ``_*.py`` modules and subpackages (the
``examples`` package) are not packs. Every rule a pack module defines must have
an ID that starts with ``<pack>/``.
"""

from __future__ import annotations

import importlib
import pkgutil

from codeveto.rules.base import REGISTRY, Registry

__all__ = ["PackError", "load_rules", "pack_names"]

_NOT_PACKS = frozenset({"base"})


class PackError(ValueError):
    """A pack module registered a rule outside its own pack."""


def pack_names() -> tuple[str, ...]:
    """Names of the pack modules in this package, sorted."""
    names = {
        info.name
        for info in pkgutil.iter_modules(__path__)
        if not info.ispkg and info.name not in _NOT_PACKS and not info.name.startswith("_")
    }
    return tuple(sorted(names))


def _check_prefixes(registry: Registry, packs: tuple[str, ...]) -> None:
    modules = {f"{__name__}.{pack}": pack for pack in packs}
    for entry in registry.all():
        pack = modules.get(getattr(entry.func, "__module__", "") or "")
        if pack is not None and entry.meta.pack != pack:
            raise PackError(f"rule {entry.id!r} is defined in pack module {pack!r}")


def load_rules() -> Registry:
    """Import every pack and return the process-wide registry.

    Idempotent: modules are imported once, so a second call registers
    nothing new and returns the same registry.
    """
    packs = pack_names()
    for pack in packs:
        importlib.import_module(f"{__name__}.{pack}")
    _check_prefixes(REGISTRY, packs)
    return REGISTRY
