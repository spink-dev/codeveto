"""Rule packs and their discovery (SPEC 5.3, 6); the rule API lives in ``codeveto.rules.base``.

Every module ``codeveto/rules/<pack>.py`` is a pack: importing it registers
its rules into :data:`codeveto.rules.base.REGISTRY`. :func:`load_rules` finds
the packs by listing this package's directory, so adding a pack never edits a
shared file. ``base.py``, private ``_*.py`` modules and subpackages (the
``examples`` package) are not packs.

Packs load one at a time. Everything the registry gains while a pack's module
is imported (its helpers included) must have IDs that start with
``<pack>/``; a pack that fails to import or breaks that rule is rolled back
(its registrations removed and its module forgotten) and :class:`PackError`
is raised, so the registry never holds part of a broken pack.
"""

from __future__ import annotations

import importlib
import pkgutil
import sys

from codeveto.rules.base import REGISTRY, Registry

__all__ = ["PackError", "load_rules", "pack_names"]

_NOT_PACKS = frozenset({"base"})


class PackError(ValueError):
    """A pack failed to import or registered a rule outside its own pack."""


def pack_names() -> tuple[str, ...]:
    """Names of the pack modules in this package, sorted."""
    names = {
        info.name
        for info in pkgutil.iter_modules(__path__)
        if not info.ispkg and info.name not in _NOT_PACKS and not info.name.startswith("_")
    }
    return tuple(sorted(names))


def _load_pack(registry: Registry, pack: str) -> None:
    module = f"{__name__}.{pack}"
    if module in sys.modules:
        # Imported before discovery ran: at least its own functions must fit.
        foreign = sorted(
            r.id
            for r in registry.all()
            if getattr(r.func, "__module__", None) == module and r.meta.pack != pack
        )
        if foreign:
            raise PackError(f"rule pack {pack!r} registered rules of other packs: {foreign}")
        return
    before = registry.ids()
    modules = set(sys.modules)

    def roll_back() -> None:
        registry.discard(registry.ids() - before)
        for name in set(sys.modules) - modules:
            if name.startswith(f"{__name__}."):
                del sys.modules[name]

    try:
        importlib.import_module(module)
    except Exception as exc:
        roll_back()
        raise PackError(f"rule pack {pack!r} failed to import ({type(exc).__name__})") from exc
    foreign = sorted(i for i in registry.ids() - before if not i.startswith(f"{pack}/"))
    if foreign:
        roll_back()
        raise PackError(f"rule pack {pack!r} registered rules of other packs: {foreign}")


def load_rules() -> Registry:
    """Import every pack and return the process-wide registry.

    Idempotent: a pack already imported is not imported again, so a second
    call registers nothing new and returns the same registry. A failing pack
    raises :class:`PackError` on every call and leaves no rule behind.
    """
    for pack in pack_names():
        _load_pack(REGISTRY, pack)
    return REGISTRY
