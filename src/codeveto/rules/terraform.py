"""Terraform pack (SPEC 6.1, 14.3, PLAN phase F): risky infrastructure in ``.tf`` files.

Every rule reads the file through one bounded block reader (:func:`_read`):
a single left-to-right pass over ``masked_code`` that jumps over string and
heredoc spans and keeps an explicit stack of open brackets. It records each
block (``resource "aws_security_group" "web" { ... }``) with its type,
labels, line range, attributes and nested blocks, and each attribute with
the offsets of its value. It is not a parser: expressions stay text, and
only literal values (an interpolation-free string, ``true``, a number) are
judged, so ``var.public`` or ``each.value.acl`` is never guessed at.
Unbalanced brackets make the file ``partial``.

Policy documents are read where they are written: ``statement`` blocks of
``data "aws_iam_policy_document"``, ``jsonencode({...})`` object literals
(tokenized from the masked code and the string spans) and JSON heredocs
(tokenized from the heredoc text, interpolations blanked).

Findings anchor to the lines that decide them (the CIDR, port, protocol,
action or version attribute, or a block header), never to the whole
block, so an unrelated edit inside an existing block does not report old
debt again. A hunk inside the block that removes one of those attributes
(a deleted ``effect = "Deny"``) counts as a change of it.

Module version pinning is shared with the deps pack: ``deps/unpinned-version``
reports a registry module without ``version`` and ``deps/url-dependency`` a
Git or archive source without a pinned ref. ``terraform/unpinned-module``
reports only what deps does not judge, a registry module whose ``version``
constraint has no upper bound, on the ``version`` line.

Only the ``source`` class is checked: ``*.tftest.hcl`` files and test
fixtures are test code, ``.terraform/`` is vendored.
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from codeveto.lexers import StringSpan
from codeveto.rules.base import FileContext, Hit, PartialCoverage, rule

_HCL = frozenset({"hcl"})
_SOURCE = frozenset({"source"})

_PARTIAL = "unbalanced brackets: Terraform block structure not fully read"

# --- Block reader -----------------------------------------------------------------------

MAX_FRAMES = 256
_STOP = re.compile(r'[{}\[\]()=\n"]')
_LAST_WORD = re.compile(r"([A-Za-z_][\w-]{0,200})[ \t\r]{0,200}$")
_WORD = re.compile(r"[A-Za-z_][\w-]{0,200}")
_BARE = re.compile(r"true|false|null|-?\d{1,20}(?:\.\d{1,20})?")


@dataclass(slots=True)
class Attr:
    """``name = value``; ``start``/``end`` are the offsets of the value."""

    name: str
    line: int
    end_line: int
    start: int
    end: int


@dataclass(slots=True, eq=False)
class Block:
    """``type "label" ... { body }`` with its attributes and nested blocks."""

    type: str
    labels: tuple[str, ...]
    line: int
    end_line: int = 0
    attrs: dict[str, Attr] = field(default_factory=dict)
    blocks: list[Block] = field(default_factory=list)

    def label(self, i: int) -> str:
        return self.labels[i] if i < len(self.labels) else ""

    def children(self, kind: str) -> list[Block]:
        return [b for b in self.blocks if b.type == kind]

    def is_resource(self, *types: str) -> bool:
        return self.type == "resource" and self.label(0) in types


@dataclass(slots=True, eq=False)
class _Frame:
    opener: str
    block: Block | None = None
    head: int = 0
    labels: list[str] = field(default_factory=list)
    attr: tuple[str, int, int] | None = None  # name, value start, line


class _Tree:
    """The blocks of one file plus value helpers bound to its text."""

    def __init__(self, ctx: FileContext) -> None:
        self.ctx = ctx
        self.text = ctx.new_text or ""
        self.masked = ctx.masked_code
        self.index = ctx.line_index
        self.top_spans = {s.start: s for s in ctx.spans.spans if isinstance(s, StringSpan)}
        flat = ctx.strings()
        self.flat = flat
        self.flat_starts = [s.start for s in flat]
        self.partial = False
        lines = max(self.index.line_count, 1)
        self.root = Block("", (), 1, lines)
        self._read()

    def line(self, offset: int) -> int:
        return self.index.line_of(offset)

    # The single pass.

    def _finish(self, frame: _Frame, at: int) -> None:
        if frame.attr is not None and frame.block is not None:
            name, start, line = frame.attr
            end_line = max(line, self.line(max(at - 1, start)))
            frame.block.attrs[name] = Attr(name, line, end_line, start, at)
        frame.attr = None
        frame.head = at + 1
        frame.labels = []

    def _read(self) -> None:
        masked, text = self.masked, self.text
        stack = [_Frame("", self.root)]
        pos = 0
        n = len(masked)
        while True:
            m = _STOP.search(masked, pos)
            if m is None:
                break
            i = m.start()
            c = masked[i]
            pos = i + 1
            top = stack[-1]
            if c == '"':
                span = self.top_spans.get(i)
                if span is not None:
                    if top.block is not None and top.attr is None and not span.interpolations:
                        top.labels.append(text[span.content_start : span.content_end])
                    pos = max(pos, span.end)
                continue
            if c == "\n":
                span = self.top_spans.get(i + 1)
                if span is not None and span.kind == "heredoc":
                    pos = max(pos, span.end)  # the body belongs to the open statement
                    continue
                if top.block is not None:
                    self._finish(top, i)
                continue
            if c == "=":
                before = masked[i - 1] if i else ""
                after = masked[i + 1] if i + 1 < n else ""
                if after in ("=", ">"):
                    pos = i + 2
                    continue
                if before in ("=", "!", "<", ">"):
                    continue
                if top.block is not None and top.attr is None:
                    w = _LAST_WORD.search(masked, max(top.head, i - 400), i)
                    if w is not None:
                        top.attr = (w.group(1), i + 1, self.line(w.start(1)))
                continue
            if c in "{[(":
                if len(stack) >= MAX_FRAMES:
                    self.partial = True
                    break
                if c == "{" and top.block is not None and top.attr is None:
                    head_start = max(top.head, i - 2000)
                    words = _WORD.findall(masked, head_start, i)
                    first = _WORD.search(masked, head_start, i)
                    if first is not None:
                        block = Block(
                            words[0],
                            (*top.labels, *words[1:]),
                            self.line(first.start()),
                        )
                        top.block.blocks.append(block)
                        stack.append(_Frame("{", block, i + 1))
                        continue
                stack.append(_Frame(c))
                continue
            # closing bracket
            if len(stack) == 1:
                self.partial = True
                continue
            frame = stack.pop()
            if frame.opener != {"}": "{", "]": "[", ")": "("}[c]:
                self.partial = True
            if frame.block is not None:
                self._finish(frame, i)
                frame.block.end_line = self.line(i)
                parent = stack[-1]
                parent.head = i + 1
                parent.labels = []
        if len(stack) > 1:
            self.partial = True
        last = max(self.index.line_count, 1)
        for frame in reversed(stack):
            if frame.block is not None:
                self._finish(frame, n)
                if frame.block.end_line == 0:
                    frame.block.end_line = last

    # Walking.

    def walk(self) -> Iterator[tuple[Block, tuple[Block, ...]]]:
        """Every block with its ancestors (outermost first), depth first, in source order."""
        todo: list[tuple[Block, tuple[Block, ...]]] = [(b, ()) for b in reversed(self.root.blocks)]
        while todo:
            block, ancestors = todo.pop()
            yield block, ancestors
            inner = (*ancestors, block)
            todo.extend((b, inner) for b in reversed(block.blocks))

    # Values.

    def _span_at(self, offset: int) -> StringSpan | None:
        k = bisect.bisect_left(self.flat_starts, offset)
        if k < len(self.flat) and self.flat[k].start == offset:
            return self.flat[k]
        return None

    def literal(self, attr: Attr | None) -> str | None:
        """An interpolation-free string's content, or a bare ``true``/``false``/number."""
        if attr is None:
            return None
        raw = self.masked[attr.start : attr.end]
        stripped = raw.strip()
        if not stripped:
            return None
        lead = attr.start + (len(raw) - len(raw.lstrip()))
        if stripped.startswith('"'):
            span = self._span_at(lead)
            if (
                span is None
                or span.interpolations
                or span.kind != "plain"
                or span.end != lead + len(stripped)
            ):
                return None
            return self.text[span.content_start : span.content_end]
        return stripped if _BARE.fullmatch(stripped) else None

    def word(self, attr: Attr | None) -> str:
        """``literal`` lower-cased, ``""`` when absent or not literal."""
        value = self.literal(attr)
        return value.strip().lower() if value is not None else ""

    def strings(self, attr: Attr | None) -> list[str]:
        """Contents of the interpolation-free string literals inside the value."""
        if attr is None:
            return []
        out = []
        k = bisect.bisect_left(self.flat_starts, attr.start)
        while k < len(self.flat) and self.flat[k].start < attr.end:
            span = self.flat[k]
            if span.kind == "plain" and not span.interpolations:
                out.append(self.text[span.content_start : span.content_end])
            k += 1
        return out

    def heredocs(self, attr: Attr) -> list[StringSpan]:
        k = bisect.bisect_left(self.flat_starts, attr.start)
        out = []
        while k < len(self.flat) and self.flat[k].start < attr.end:
            if self.flat[k].kind == "heredoc":
                out.append(self.flat[k])
            k += 1
        return out


def _read(ctx: FileContext) -> _Tree:
    return _Tree(ctx)


def _ranges(block: Block, *attrs: Attr | None) -> list[tuple[int, int]]:
    out = [(block.line, block.line)]
    out.extend((a.line, a.end_line) for a in attrs if a is not None)
    return out


def _anchor(
    ctx: FileContext,
    ranges: Iterable[tuple[int, int]],
    within: tuple[int, int] | None = None,
    removed: re.Pattern[str] | None = None,
) -> int | None:
    """The first added line in ``ranges``; else, with ``removed``, the new-side anchor of a
    hunk inside ``within`` whose removed lines match it (an attribute that was deleted)."""
    added = ctx.added_lines
    best: int | None = None
    for start, end in ranges:
        for n in range(start, end + 1):
            if n in added:
                if best is None or n < best:
                    best = n
                break
    if best is not None or removed is None or within is None:
        return best
    old = ctx.old_lines
    for h in ctx.change.hunks:
        if not h.old_count:
            continue
        at = h.new_start if h.new_count else max(h.new_start, 1)
        if not within[0] <= at <= within[1]:
            continue
        if any(removed.search(old[k - 1]) for k in h.old_lines if k <= len(old)):
            return at
    return None


def _done(tree: _Tree) -> None:
    if tree.partial:
        raise PartialCoverage(_PARTIAL)


def _top_level(ancestors: tuple[Block, ...], block: Block) -> Block:
    return ancestors[0] if ancestors else block


# --- public-bucket-acl ------------------------------------------------------------------

_PUBLIC_ACLS = {"public-read": None, "public-read-write": None, "authenticated-read": "warning"}
_ALL_USERS = "acs.amazonaws.com/groups/global/allusers"
_AUTH_USERS = "acs.amazonaws.com/groups/global/authenticatedusers"
_GCS_PUBLIC = frozenset({"allusers", "allauthenticatedusers"})
_GCS_PREDEFINED = frozenset({"publicread", "publicreadwrite"})


def _public_bucket(tree: _Tree) -> Iterator[tuple[Block, Attr, str, str, str | None]]:
    """``(block, attr, evidence, message, severity)`` of each public grant."""
    for block, ancestors in tree.walk():
        outer = _top_level(ancestors, block)
        if outer.type not in ("resource", "module"):
            continue
        kind = outer.label(0)
        attrs = block.attrs
        acl = tree.word(attrs.get("acl"))
        if acl in _PUBLIC_ACLS:
            yield (
                block,
                attrs["acl"],
                f"acl = {acl}",
                f"Canned ACL {acl} makes the bucket or object readable by "
                + ("any AWS account" if acl == "authenticated-read" else "anyone"),
                _PUBLIC_ACLS[acl],
            )
        if block.type == "grantee":
            uri = tree.word(attrs.get("uri"))
            if uri.endswith(_ALL_USERS):
                yield block, attrs["uri"], "grantee AllUsers", "ACL grant to AllUsers", None
            elif uri.endswith(_AUTH_USERS):
                yield (
                    block,
                    attrs["uri"],
                    "grantee AuthenticatedUsers",
                    "ACL grant to every AWS account (AuthenticatedUsers)",
                    "warning",
                )
        if block is outer and kind.startswith("google_storage_bucket_iam_"):
            for name in ("member", "members"):
                found = {s.lower() for s in tree.strings(attrs.get(name))} & _GCS_PUBLIC
                if found:
                    who = ", ".join(sorted(found))
                    yield block, attrs[name], f"{kind} {who}", f"Bucket IAM grant to {who}", None
        if block is outer and kind in ("google_storage_bucket_acl", "google_storage_bucket"):
            predefined = (tree.literal(attrs.get("predefined_acl")) or "").strip()
            if predefined.lower() in _GCS_PREDEFINED:
                yield (
                    block,
                    attrs["predefined_acl"],
                    f"predefined_acl = {predefined}",
                    f"Predefined ACL {predefined} makes the bucket public",
                    None,
                )
            entities = [s for s in tree.strings(attrs.get("role_entity")) if ":" in s]
            if any(s.split(":", 1)[1].lower() in _GCS_PUBLIC for s in entities):
                yield (
                    block,
                    attrs["role_entity"],
                    "role_entity allUsers",
                    "Bucket ACL entry for allUsers",
                    None,
                )
        if block is outer and kind == "azurerm_storage_container":
            access = tree.word(attrs.get("container_access_type"))
            if access in ("blob", "container"):
                yield (
                    block,
                    attrs["container_access_type"],
                    f"container_access_type = {access}",
                    f"Container access type {access} allows anonymous reads",
                    None,
                )


@rule(
    id="terraform/public-bucket-acl",
    severity="error",
    title="Storage bucket made public",
    languages=_HCL,
    classes=_SOURCE,
    rationale=(
        "A public-read or public-read-write canned ACL, an ACL grant to the AllUsers group, "
        "a GCS IAM binding or ACL for allUsers or allAuthenticatedUsers, or an Azure container "
        "with blob or container access lets anyone on the internet list or read (or write) "
        "the data. Public buckets are the most common cause of cloud data leaks. A bucket that "
        "really serves public content (a static site) is better fronted by a CDN with origin "
        "access; if it must stay public, waive the finding with the reason. "
        "authenticated-read and AuthenticatedUsers (any AWS account, not just yours) are "
        "warnings. Values computed from variables are not judged."
    ),
    hint=(
        "Keep the ACL private and grant access through a bucket policy for specific principals, "
        "or serve public content through a CDN with origin access control."
    ),
    tags={"terraform", "security", "cloud", "cwe-732"},
)
def public_bucket_acl(ctx: FileContext) -> Iterator[Hit]:
    """Public canned ACLs, AllUsers grants, GCS allUsers and public Azure containers."""
    tree = _read(ctx)
    for _block, attr, evidence, message, severity in _public_bucket(tree):
        at = _anchor(ctx, [(attr.line, attr.end_line)])
        if at is not None:
            yield Hit(at, message=message, evidence=evidence, severity=severity)
    _done(tree)


# --- open-admin-ingress / open-ingress --------------------------------------------------

_OPEN_CIDRS = frozenset({"0.0.0.0/0", "::/0"})
_AZURE_ANY = frozenset({"*", "0.0.0.0/0", "::/0", "internet", "any"})
_ICMP = frozenset({"icmp", "icmpv6", "1", "58"})
_ALL_PROTOCOLS = frozenset({"-1", "all", "*"})
_ADMIN_PORTS = (22, 3389)
_WEB_PORTS = frozenset({80, 443})
_INGRESS_KEYS = re.compile(
    r"cidr|port|protocol|\btype\b|direction|access|source_(?:ranges|address)", re.IGNORECASE
)
_PORT_RANGE = re.compile(r"\s{0,10}(\d{1,5})\s{0,10}(?:-\s{0,10}(\d{1,5})\s{0,10})?")


@dataclass(slots=True)
class _Exposure:
    block: Block
    ranges: list[tuple[int, int]]
    within: tuple[int, int]
    admin: bool
    evidence: str
    message: str


def _port(value: str | None) -> int | None:
    if value is None:
        return None
    value = value.strip()
    return int(value) if value.isdigit() and len(value) <= 5 else None


def _port_range(value: str) -> tuple[int, int] | None:
    if value.strip() == "*":
        return 0, 65535
    m = _PORT_RANGE.fullmatch(value)
    if m is None:
        return None
    low = int(m.group(1))
    return low, int(m.group(2)) if m.group(2) else low


def _classify(
    port_ranges: list[tuple[int, int]] | None, cidr: str, where: str
) -> tuple[bool, str, str] | None:
    """``(admin, evidence, message)`` for ports open to ``cidr``, or ``None`` (web ports).

    ``port_ranges`` is ``None`` when the ports are computed.
    """
    if port_ranges is None:
        return (
            False,
            f"{where} {cidr} computed ports",
            f"Ingress from {cidr} on ports computed at plan time",
        )
    if any(low <= 0 and high >= 65535 for low, high in port_ranges):
        return True, f"{where} {cidr} all ports", f"Every port open to the internet ({cidr})"
    for port in _ADMIN_PORTS:
        if any(low <= port <= high for low, high in port_ranges):
            name = "SSH" if port == 22 else "RDP"
            return (
                True,
                f"{where} {cidr} port {port}",
                f"{name} (port {port}) open to the internet ({cidr})",
            )
    if all(low == high and low in _WEB_PORTS for low, high in port_ranges):
        return None
    shown = ", ".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in port_ranges)
    return False, f"{where} {cidr} ports {shown}", f"Port {shown} open to the internet ({cidr})"


def _aws_exposure(
    tree: _Tree, block: Block, cidr_names: tuple[str, ...], protocol_name: str, extra: tuple
) -> _Exposure | None:
    attrs = block.attrs
    cidrs = sorted(
        {s.strip() for n in cidr_names for s in tree.strings(attrs.get(n))} & _OPEN_CIDRS
    )
    if not cidrs:
        return None
    protocol = tree.word(attrs.get(protocol_name))
    if protocol in _ICMP:
        return None
    low, high = (
        _port(tree.literal(attrs.get("from_port"))),
        _port(tree.literal(attrs.get("to_port"))),
    )
    if protocol in _ALL_PROTOCOLS:
        ports: list[tuple[int, int]] | None = [(0, 65535)]
    elif low is None or high is None:
        ports = None
    else:
        ports = [(min(low, high), max(low, high))]
    verdict = _classify(
        ports, "/".join(cidrs), block.type if block.type != "resource" else block.label(0)
    )
    if verdict is None:
        return None
    named = [attrs.get(n) for n in (*cidr_names, protocol_name, "from_port", "to_port", *extra)]
    return _Exposure(block, _ranges(block, *named), (block.line, block.end_line), *verdict)


def _gcp_exposure(tree: _Tree, block: Block) -> _Exposure | None:
    attrs = block.attrs
    direction = attrs.get("direction")
    if direction is not None and tree.word(direction) != "ingress":
        return None
    cidrs = sorted({s.strip() for s in tree.strings(attrs.get("source_ranges"))} & _OPEN_CIDRS)
    if not cidrs:
        return None
    ports: list[tuple[int, int]] | None = []
    allows = block.children("allow")
    for allow in allows:
        protocol = tree.word(allow.attrs.get("protocol"))
        if protocol in _ICMP:
            continue
        listed = allow.attrs.get("ports")
        if protocol in _ALL_PROTOCOLS or listed is None:
            if ports is not None:
                ports.append((0, 65535))
            continue
        values = [_port_range(s) for s in tree.strings(listed)]
        if not values or any(v is None for v in values) or ports is None:
            ports = None
            continue
        ports.extend(v for v in values if v is not None)
    if ports == []:
        return None
    verdict = _classify(ports, "/".join(cidrs), "google_compute_firewall")
    if verdict is None:
        return None
    ranges = _ranges(block, direction, attrs.get("source_ranges"))
    for allow in allows:
        ranges.append((allow.line, allow.end_line))
    return _Exposure(block, ranges, (block.line, block.end_line), *verdict)


def _azure_exposure(tree: _Tree, block: Block) -> _Exposure | None:
    attrs = block.attrs
    if tree.word(attrs.get("direction")) != "inbound" or tree.word(attrs.get("access")) != "allow":
        return None
    sources = {tree.word(attrs.get("source_address_prefix"))}
    sources |= {s.strip().lower() for s in tree.strings(attrs.get("source_address_prefixes"))}
    found = sorted(sources & _AZURE_ANY)
    if not found:
        return None
    if tree.word(attrs.get("protocol")) in _ICMP:
        return None
    ports: list[tuple[int, int]] | None = []
    single = attrs.get("destination_port_range")
    if single is not None:
        value = tree.literal(single)
        parsed = _port_range(value) if value is not None else None
        ports = [parsed] if parsed is not None else None
    listed = attrs.get("destination_port_ranges")
    if listed is not None and ports is not None:
        values = [_port_range(s) for s in tree.strings(listed)]
        if not values or any(v is None for v in values):
            ports = None
        else:
            ports.extend(v for v in values if v is not None)
    if ports == []:
        return None
    verdict = _classify(ports, found[0], "security_rule")
    if verdict is None:
        return None
    named = [
        attrs.get(n)
        for n in (
            "direction",
            "access",
            "protocol",
            "source_address_prefix",
            "source_address_prefixes",
            "destination_port_range",
            "destination_port_ranges",
        )
    ]
    return _Exposure(block, _ranges(block, *named), (block.line, block.end_line), *verdict)


def _exposures(tree: _Tree) -> Iterator[_Exposure]:
    for block, ancestors in tree.walk():
        if ancestors:
            continue
        found: list[_Exposure | None] = []
        if block.is_resource("aws_security_group"):
            for child in block.children("ingress"):
                found.append(
                    _aws_exposure(tree, child, ("cidr_blocks", "ipv6_cidr_blocks"), "protocol", ())
                )
        elif block.is_resource("aws_security_group_rule"):
            if tree.word(block.attrs.get("type")) == "ingress":
                found.append(
                    _aws_exposure(
                        tree, block, ("cidr_blocks", "ipv6_cidr_blocks"), "protocol", ("type",)
                    )
                )
        elif block.is_resource("aws_vpc_security_group_ingress_rule"):
            found.append(_aws_exposure(tree, block, ("cidr_ipv4", "cidr_ipv6"), "ip_protocol", ()))
        elif block.is_resource("google_compute_firewall"):
            found.append(_gcp_exposure(tree, block))
        elif block.is_resource("azurerm_network_security_rule"):
            found.append(_azure_exposure(tree, block))
        elif block.is_resource("azurerm_network_security_group"):
            found.extend(_azure_exposure(tree, child) for child in block.children("security_rule"))
        yield from (f for f in found if f is not None)


def _ingress_hits(ctx: FileContext, admin: bool) -> Iterator[Hit]:
    tree = _read(ctx)
    for exposure in _exposures(tree):
        if exposure.admin != admin:
            continue
        at = _anchor(ctx, exposure.ranges, exposure.within, _INGRESS_KEYS)
        if at is not None:
            yield Hit(at, message=exposure.message, evidence=exposure.evidence)
    _done(tree)


@rule(
    id="terraform/open-admin-ingress",
    severity="error",
    title="SSH, RDP or every port open to the internet",
    languages=_HCL,
    classes=_SOURCE,
    rationale=(
        "A security group, firewall or network security rule that admits 0.0.0.0/0 or ::/0 "
        "to port 22 (SSH), 3389 (RDP) or every port exposes the host's login service or "
        "every service to the whole internet, where scanners find it within minutes and "
        "brute-force it. Reach admin ports through a bastion, VPN, SSM Session Manager or "
        "IAP, or restrict the source range. Covers aws_security_group ingress blocks, "
        "aws_security_group_rule, aws_vpc_security_group_ingress_rule, "
        "google_compute_firewall and Azure network security rules; CIDRs and ports computed "
        "from variables are not judged here (open-ingress reports open CIDRs with computed "
        "ports)."
    ),
    hint="Restrict the source to known ranges, or reach the host through a bastion, VPN or SSM.",
    tags={"terraform", "security", "cloud", "network", "cwe-284"},
)
def open_admin_ingress(ctx: FileContext) -> Iterator[Hit]:
    """``0.0.0.0/0`` or ``::/0`` ingress covering port 22, 3389 or all ports."""
    yield from _ingress_hits(ctx, admin=True)


@rule(
    id="terraform/open-ingress",
    severity="warning",
    title="Port open to the internet",
    languages=_HCL,
    classes=_SOURCE,
    rationale=(
        "Ingress from 0.0.0.0/0 or ::/0 exposes the port to everyone. That is right for a "
        "public endpoint and wrong for a database, cache or internal API, so each new open "
        "rule deserves a look. HTTP and HTTPS alone (80, 443) are the usual public endpoints "
        "and are not reported; SSH, RDP and all ports are open-admin-ingress. An open CIDR "
        "with ports computed at plan time is reported here."
    ),
    hint="Restrict the source CIDR unless the port is meant to be public.",
    tags={"terraform", "security", "cloud", "network"},
)
def open_ingress(ctx: FileContext) -> Iterator[Hit]:
    """Internet-wide ingress on ports other than 22, 3389, 80 and 443."""
    yield from _ingress_hits(ctx, admin=False)


# --- public-database --------------------------------------------------------------------


@rule(
    id="terraform/public-database",
    severity="error",
    title="Database made publicly accessible",
    languages=_HCL,
    classes=_SOURCE,
    rationale=(
        "publicly_accessible = true gives an RDS, Aurora, Redshift, Neptune or DMS instance "
        "a public DNS name and address, so only its security group and password stand "
        "between the database and the internet. Databases belong in private subnets, "
        "reached from the application or through a bastion. Reported on resources and on "
        "module arguments of that name; a value from a variable is not judged."
    ),
    hint="Set publicly_accessible = false and reach the database from inside the VPC.",
    tags={"terraform", "security", "cloud", "database"},
)
def public_database(ctx: FileContext) -> Iterator[Hit]:
    """``publicly_accessible = true`` in a resource or module block."""
    tree = _read(ctx)
    for block, ancestors in tree.walk():
        if ancestors or block.type not in ("resource", "module"):
            continue
        attr = block.attrs.get("publicly_accessible")
        if tree.word(attr) == "true" and attr is not None:
            at = _anchor(ctx, [(attr.line, attr.end_line)])
            if at is not None:
                yield Hit(at, evidence="publicly_accessible = true")
    _done(tree)


# --- iam-wildcard -----------------------------------------------------------------------

_IAM_KEYS = re.compile(r"\b(?:effect|actions?|resources?)\b", re.IGNORECASE)
_HCL_TOKEN = re.compile(r'[{}\[\],:=()"]|[A-Za-z_][\w.*-]{0,300}|-?\d[\w.]{0,60}')
_JSON_TOKEN = re.compile(
    r'[{}\[\],:]|"(?:[^"\\\n]|\\.){0,4000}"|[A-Za-z_][\w.*-]{0,300}|-?\d[\w.+-]{0,60}'
)
_MAX_POLICY_CHARS = 200_000


@dataclass(slots=True)
class _Entry:
    values: list[str]
    literal: bool
    first: int
    last: int


@dataclass(slots=True, eq=False)
class _Obj:
    line: int
    entries: dict[str, _Entry] = field(default_factory=dict)
    key: tuple[str, int] | None = None
    last: tuple[str, int] | None = None

    def put(self, values: list[str], literal: bool, end: int) -> None:
        if self.key is not None:
            name, line = self.key
            self.entries[name.lower()] = _Entry(values, literal, line, end)
        self.key = None
        self.last = None


@dataclass(slots=True, eq=False)
class _List:
    line: int
    owner: _Obj | None
    items: list[str] = field(default_factory=list)
    literal: bool = True


Token = tuple[str, str | None, int]  # kind ("{", "str", "word", ...), value, line


def _objects(tokens: Iterable[Token]) -> Iterator[_Obj]:
    """Each object literal in ``tokens`` with its scalar and list-of-scalar entries."""
    stack: list[_Obj | _List] = []
    for kind, value, line in tokens:
        top = stack[-1] if stack else None
        if kind in ("{", "["):
            if len(stack) >= MAX_FRAMES:
                return
            owner = top if isinstance(top, _Obj) and top.key is not None else None
            if kind == "{":
                if owner is not None:
                    owner.put([], False, line)
                stack.append(_Obj(line))
            else:
                stack.append(_List(line, owner))
            continue
        if kind in ("}", "]"):
            if not stack:
                continue
            node = stack.pop()
            if isinstance(node, _Obj):
                yield node
                parent = stack[-1] if stack else None
                if isinstance(parent, _List):
                    parent.literal = False
            elif node.owner is not None and node.owner.key is not None:
                node.owner.put(node.items, node.literal, line)
            continue
        if top is None:
            continue
        if kind in ("=", ":"):
            if isinstance(top, _Obj) and top.key is None and top.last is not None:
                top.key, top.last = top.last, None
            continue
        if kind == ",":
            if isinstance(top, _Obj):
                top.key = top.last = None
            continue
        if isinstance(top, _List):
            if kind == "str" and value is not None:
                top.items.append(value)
            else:
                top.literal = False
            continue
        if top.key is not None:
            literal = kind == "str" and value is not None
            top.put([value] if literal and value is not None else [], literal, line)
        elif value is not None:
            top.last = (value, line)


def _hcl_tokens(tree: _Tree, start: int, end: int) -> Iterator[Token]:
    masked = tree.masked
    pos = start
    while True:
        m = _HCL_TOKEN.search(masked, pos, end)
        if m is None:
            return
        tok = m.group()
        pos = m.end()
        if tok == '"':
            span = tree._span_at(m.start())
            if span is None:
                continue
            pos = max(pos, span.end)
            plain = span.kind == "plain" and not span.interpolations
            value = tree.text[span.content_start : span.content_end] if plain else None
            yield "str", value, tree.line(m.start())
        elif tok in ("(", ")"):
            continue
        elif tok in "{}[],:=":
            yield tok, None, tree.line(m.start())
        else:
            yield "word", tok, tree.line(m.start())


def _json_tokens(tree: _Tree, span: StringSpan) -> Iterator[Token]:
    start, end = span.content_start, span.content_end
    chars = list(tree.text[start:end])
    for interp in span.interpolations:
        lo, hi = max(interp.start - 2, start), min(interp.end + 1, end)
        for k in range(lo, hi):
            if chars[k - start] != "\n":
                chars[k - start] = " "
        if lo < hi:
            chars[lo - start] = "x"
    body = "".join(chars)
    for m in _JSON_TOKEN.finditer(body):
        tok = m.group()
        line = tree.line(start + m.start())
        if tok.startswith('"'):
            yield "str", tok[1:-1], line
        elif tok in "{}[],:":
            yield tok, None, line
        else:
            yield "word", tok, line


def _wildcard(obj_entries: dict[str, _Entry]) -> list[_Entry] | None:
    """The deciding entries when the statement allows action ``*`` on resource ``*``."""
    action = obj_entries.get("action")
    resource = obj_entries.get("resource")
    if action is None or resource is None:
        return None
    if "*" not in action.values or "*" not in resource.values:
        return None
    effect = obj_entries.get("effect")
    if effect is not None and (
        not effect.literal or [v.strip().lower() for v in effect.values] != ["allow"]
    ):
        return None
    return [e for e in (action, resource, effect) if e is not None]


def _wildcard_statements(tree: _Tree) -> Iterator[tuple[list[tuple[int, int]], tuple[int, int]]]:
    """``(deciding line ranges, statement lines)`` of each Allow ``*`` on ``*`` statement."""
    seen_attrs: list[Attr] = list(tree.root.attrs.values())
    for block, ancestors in tree.walk():
        seen_attrs.extend(block.attrs.values())
        if block.type != "statement" or not ancestors:
            continue
        owner = ancestors[-1]
        if not (owner.type == "data" and owner.label(0) == "aws_iam_policy_document"):
            continue
        attrs = block.attrs
        effect = attrs.get("effect")
        if effect is not None and tree.word(effect) != "allow":
            continue
        actions, resources = attrs.get("actions"), attrs.get("resources")
        if "*" in tree.strings(actions) and "*" in tree.strings(resources):
            yield _ranges(block, actions, resources, effect), (block.line, block.end_line)
    for attr in seen_attrs:
        if attr.end - attr.start > _MAX_POLICY_CHARS:
            continue
        sources: list[Iterable[Token]] = []
        if "{" in tree.masked[attr.start : attr.end]:
            sources.append(_hcl_tokens(tree, attr.start, attr.end))
        sources.extend(_json_tokens(tree, span) for span in tree.heredocs(attr))
        for tokens in sources:
            for obj in _objects(tokens):
                deciding = _wildcard(obj.entries)
                if deciding is not None:
                    last = max(e.last for e in deciding)
                    yield [(e.first, e.last) for e in deciding], (obj.line, max(last, obj.line))


@rule(
    id="terraform/iam-wildcard",
    severity="error",
    title="IAM policy allows every action on every resource",
    languages=_HCL,
    classes=_SOURCE,
    rationale=(
        'An Allow statement with action "*" on resource "*" grants full administrator '
        "rights to whoever holds the policy: a leaked key, a compromised workload or a "
        "confused-deputy service can then do anything in the account, including disabling "
        "logging and creating new admins. Read from aws_iam_policy_document statement "
        "blocks, jsonencode() policies and JSON heredocs; Deny statements and service "
        'wildcards such as "s3:*" are not reported, nor are values computed from variables.'
    ),
    hint="Grant the specific actions on the specific resource ARNs the workload needs.",
    tags={"terraform", "security", "cloud", "iam", "cwe-269"},
)
def iam_wildcard(ctx: FileContext) -> Iterator[Hit]:
    """``Action = "*"`` with ``Resource = "*"`` in an Allow statement."""
    tree = _read(ctx)
    for ranges, within in _wildcard_statements(tree):
        at = _anchor(ctx, ranges, within, _IAM_KEYS)
        if at is not None:
            yield Hit(
                at,
                message='Allow statement with action "*" on resource "*"',
                evidence="Action * Resource *",
            )
    _done(tree)


# --- unencrypted-storage ----------------------------------------------------------------

_ENCRYPTION_SWITCHES = ("encrypted", "storage_encrypted", "at_rest_encryption_enabled")
# resource type -> (encryption attribute, attributes that make encryption inherited or set)
_MUST_ENCRYPT = {
    "aws_db_instance": (
        "storage_encrypted",
        ("replicate_source_db", "snapshot_identifier", "kms_key_id", "restore_to_point_in_time"),
    ),
    "aws_rds_cluster": (
        "storage_encrypted",
        (
            "replication_source_identifier",
            "snapshot_identifier",
            "global_cluster_identifier",
            "kms_key_id",
            "restore_to_point_in_time",
        ),
    ),
    "aws_ebs_volume": ("encrypted", ("snapshot_id", "kms_key_id")),
    "aws_efs_file_system": ("encrypted", ("kms_key_id",)),
}
_ENCRYPT_KEYS = re.compile(r"encrypt", re.IGNORECASE)


def _unencrypted(tree: _Tree) -> Iterator[tuple[list[tuple[int, int]], tuple[int, int], str, str]]:
    for block, ancestors in tree.walk():
        outer = _top_level(ancestors, block)
        if outer.type not in ("resource", "module"):
            continue
        attrs = block.attrs
        for name in _ENCRYPTION_SWITCHES:
            if tree.word(attrs.get(name)) == "false":
                attr = attrs[name]
                yield (
                    [(attr.line, attr.end_line)],
                    (attr.line, attr.end_line),
                    f"{name} = false",
                    f"{name} = false stores the data unencrypted",
                )
        if block.type == "encrypt_at_rest" and tree.word(attrs.get("enabled")) == "false":
            attr = attrs["enabled"]
            yield (
                [(block.line, block.line), (attr.line, attr.end_line)],
                (block.line, block.end_line),
                "encrypt_at_rest disabled",
                "Encryption at rest is disabled",
            )
        if block is outer and block.type == "resource":
            kind = block.label(0)
            if kind == "aws_kinesis_stream" and tree.word(attrs.get("encryption_type")) == "none":
                attr = attrs["encryption_type"]
                yield (
                    [(attr.line, attr.end_line)],
                    (attr.line, attr.end_line),
                    "encryption_type = NONE",
                    "Kinesis stream without encryption",
                )
            if kind not in _MUST_ENCRYPT:
                continue
            switch, inherited = _MUST_ENCRYPT[kind]
            if switch in attrs or any(a in attrs for a in inherited):
                continue
            if any(child.type in inherited for child in block.blocks):
                continue
            if kind == "aws_rds_cluster" and tree.word(attrs.get("engine_mode")) == "serverless":
                continue
            if kind == "aws_db_instance" and tree.word(attrs.get("engine")).startswith("aurora"):
                continue  # encryption is the cluster's
            yield (
                [(block.line, block.line)],
                (block.line, block.end_line),
                f"{kind} without {switch}",
                f"{kind} without {switch}: the provider default is unencrypted",
            )


@rule(
    id="terraform/unencrypted-storage",
    severity="warning",
    title="Storage without encryption at rest",
    languages=_HCL,
    classes=_SOURCE,
    rationale=(
        "Unencrypted volumes, databases, file systems and streams leave the data readable "
        "in snapshots, backups and decommissioned media, and fail most compliance "
        "baselines. Reported: encrypted, storage_encrypted or at_rest_encryption_enabled "
        "set to false (resources, nested device blocks and module arguments), "
        "encrypt_at_rest { enabled = false }, a Kinesis stream with encryption_type NONE, "
        "and aws_db_instance, aws_rds_cluster, aws_ebs_volume and aws_efs_file_system "
        "without the encryption argument (their provider default is unencrypted) unless "
        "they restore from a snapshot or replicate an encrypted source. An account-wide "
        "EBS default encryption setting cannot be seen from the file, hence a warning."
    ),
    hint="Turn encryption on (storage_encrypted = true or encrypted = true, with a KMS key).",
    tags={"terraform", "security", "cloud", "encryption", "cwe-311"},
)
def unencrypted_storage(ctx: FileContext) -> Iterator[Hit]:
    """Encryption switched off, or left at an unencrypted provider default."""
    tree = _read(ctx)
    for ranges, within, evidence, message in _unencrypted(tree):
        at = _anchor(ctx, ranges, within, _ENCRYPT_KEYS)
        if at is not None:
            yield Hit(at, message=message, evidence=evidence)
    _done(tree)


# --- unpinned-module --------------------------------------------------------------------

_REGISTRY = re.compile(
    r"(?:[\w.-]{1,253}/)?[\w-]{1,100}/[\w-]{1,100}/[\w-]{1,100}(?://[\w./-]{0,300})?"
)
_CONSTRAINT = re.compile(
    r"\s{0,20}(=|!=|>=|<=|>|<|~>)?\s{0,20}v?(\d{1,10}(?:\.\d{1,10}){0,2})(?:[-+][\w.+-]{0,100})?\s{0,20}"
)
_MODULE_KEYS = re.compile(r"\b(?:version|source)\b")


def _registry_source(source: str) -> bool:
    s = source.strip()
    if s.startswith(("./", "../", "git::", "git@", "hg::", "s3::", "gcs::")) or "://" in s:
        return False
    if re.match(r"(?:github\.com|bitbucket\.org)/", s):
        return False
    return _REGISTRY.fullmatch(s) is not None


def _open_ended(constraint: str) -> bool:
    """Does the version constraint accept every future major release?"""
    parts = [p for p in constraint.split(",") if p.strip()]
    if not parts:
        return False
    for part in parts:
        m = _CONSTRAINT.fullmatch(part)
        if m is None:
            return False  # syntax this rule does not judge
        op = m.group(1) or "="
        components = m.group(2).count(".") + 1
        if op in ("=", "<", "<=") or (op == "~>" and components >= 2):
            return False
    return True


@rule(
    id="terraform/unpinned-module",
    severity="warning",
    title="Registry module version without an upper bound",
    languages=_HCL,
    classes=_SOURCE,
    rationale=(
        "Terraform's lock file (.terraform.lock.hcl) records providers only: module versions "
        "are resolved again on every terraform init. A constraint without an upper bound "
        '(">= 3.0", "> 2", "~> 5", which allows any newer major) pulls the next major '
        "release, with its breaking changes or a compromised publish, into the next plan. "
        "HashiCorp recommends exact versions for third-party modules. A missing version is "
        "deps/unpinned-version and an unpinned Git source deps/url-dependency; this rule "
        "covers only registry modules with an open-ended version."
    ),
    hint='Pin an exact version (version = "5.8.1") or bound it ("~> 5.8").',
    tags={"terraform", "supply-chain", "deps"},
)
def unpinned_module(ctx: FileContext) -> Iterator[Hit]:
    """``module`` blocks from a registry whose ``version`` has no upper bound."""
    tree = _read(ctx)
    for block in tree.root.blocks:
        if block.type != "module":
            continue
        source_attr, version_attr = block.attrs.get("source"), block.attrs.get("version")
        source, version = tree.literal(source_attr), tree.literal(version_attr)
        if source is None or version is None or version_attr is None:
            continue
        if not _registry_source(source) or not _open_ended(version):
            continue
        # The version line first: deps reports the module's source line.
        at = _anchor(ctx, [(version_attr.line, version_attr.end_line)]) or _anchor(
            ctx, _ranges(block, source_attr)[1:], (block.line, block.end_line), _MODULE_KEYS
        )
        if at is not None:
            yield Hit(
                at,
                message=f"Module version {version.strip()} accepts any newer major release",
                evidence=f"{source.strip()} {version.strip()}",
            )
    _done(tree)
