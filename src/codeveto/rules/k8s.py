"""Kubernetes pack (SPEC 6.1, 14.1, 14.3, PLAN phase F): risky workload manifests.

Kubernetes manifests stay ``yaml`` files (SPEC 14.1); this pack recognises a
document by a top-level ``apiVersion`` and ``kind`` (items of a ``kind:
List`` count too) and reads it through ``ctx.yaml`` (the bounded
``yamlish`` reader), so multi-document files work and comments, strings and
block scalars never trigger a rule. Pod specs are found structurally: any
mapping with a ``containers`` sequence, which covers Pods, every workload
template (Deployment, StatefulSet, DaemonSet, Job, CronJob...) and custom
resources that embed a pod template (Argo Rollouts, Knative). Hits land on
the line of the deciding key or list item, so editing a neighbouring line
does not report it again.

Helm chart templates are Go templates, not YAML (SPEC 14.6): for a file
under a ``templates/`` directory with a template action outside quoted
scalars ``ctx.yaml`` is empty, so the pack does not run on it, and the
engine marks the file ``partial`` with the benign reason ``yaml template``.
Elsewhere ``{{ ... }}`` actions in block position make the YAML reader drop
the document and report it as unsupported (``partial`` coverage). The pack
checks the documents the reader could read, and skips image references that
are templates (``{{ .Values.image }}``, ``${IMAGE}``) since the rendered
value is unknown. Only the ``config`` class is checked: manifests under test
directories are fixtures, and vendored charts are not the change's own.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator

from codeveto.rules.base import FileContext, Hit, rule
from codeveto.yamlish import YamlEntry, YamlMap, YamlNode, YamlScalar, YamlSeq

_YAML = frozenset({"yaml"})
_CONFIG = frozenset({"config"})
_CONTAINER_KEYS = ("initContainers", "containers", "ephemeralContainers")

# --- Reading manifests ------------------------------------------------------------------


def _scalar(node: YamlNode | None) -> str | None:
    return node.value if isinstance(node, YamlScalar) else None


def _true(entry: YamlEntry | None) -> bool:
    """A plain ``true`` (a quoted "true" is a string, which the API server rejects)."""
    if entry is None or not isinstance(entry.value, YamlScalar):
        return False
    return entry.value.style == "plain" and entry.value.value.strip().lower() == "true"


def _map(node: YamlNode | None) -> YamlMap | None:
    return node if isinstance(node, YamlMap) else None


def _is_manifest(node: YamlNode | None) -> bool:
    if not isinstance(node, YamlMap):
        return False
    return bool(_scalar(node.get("apiVersion"))) and bool(_scalar(node.get("kind")))


def _manifests(ctx: FileContext) -> Iterator[YamlMap]:
    """Each Kubernetes object of the file: documents with ``apiVersion`` and ``kind``."""
    result = ctx.yaml
    if result is None:
        return
    for doc in result.documents:
        root = doc.root
        if not isinstance(root, YamlMap) or not _is_manifest(root):
            continue
        yield root
        items = root.get("items")
        if (_scalar(root.get("kind")) or "").endswith("List") and isinstance(items, YamlSeq):
            for item in items.items:
                if isinstance(item, YamlMap) and _is_manifest(item):
                    yield item


def _pod_specs(manifest: YamlMap) -> Iterator[YamlMap]:
    """Every mapping below ``manifest`` that holds a ``containers`` sequence."""
    todo: list[YamlNode] = [manifest]
    while todo:
        node = todo.pop()
        if isinstance(node, YamlMap):
            if isinstance(node.get("containers"), YamlSeq):
                yield node
                continue
            todo.extend(e.value for e in reversed(node.entries) if e.value is not None)
        elif isinstance(node, YamlSeq):
            todo.extend(item for item in reversed(node.items) if item is not None)


def _containers(spec: YamlMap) -> Iterator[YamlMap]:
    for key in _CONTAINER_KEYS:
        seq = spec.get(key)
        if isinstance(seq, YamlSeq):
            yield from (item for item in seq.items if isinstance(item, YamlMap))


def _all_containers(ctx: FileContext) -> Iterator[tuple[YamlMap, YamlMap]]:
    """``(pod spec, container)`` for every container of every manifest."""
    for manifest in _manifests(ctx):
        for spec in _pod_specs(manifest):
            for container in _containers(spec):
                yield spec, container


def _name(container: YamlMap) -> str:
    return (_scalar(container.get("name")) or "").strip() or "(unnamed)"


def _security(node: YamlMap) -> YamlMap | None:
    return _map(node.get("securityContext"))


def _first_added(ctx: FileContext, ranges: Iterable[tuple[int, int]]) -> int | None:
    added = ctx.added_lines
    for start, end in ranges:
        for n in range(start, end + 1):
            if n in added:
                return n
    return None


def _entry_hit(entry: YamlEntry, message: str, evidence: str) -> Hit:
    end = entry.value.end_line if entry.value is not None else entry.key_line
    return Hit(
        entry.key_line, end_line=max(end, entry.key_line), message=message, evidence=evidence
    )


# --- privileged-container ---------------------------------------------------------------


@rule(
    id="k8s/privileged-container",
    severity="error",
    title="Privileged container",
    languages=_YAML,
    classes=_CONFIG,
    rationale=(
        "securityContext.privileged: true gives the container every capability and access to "
        "all host devices, with no seccomp or AppArmor confinement: a process that escapes "
        "or is compromised in it owns the node, and through the node's credentials often the "
        "cluster. Node agents that truly need it (some CNI and storage drivers) are the "
        "exception and are better scoped with specific capabilities."
    ),
    hint="Drop privileged and add only the specific capabilities the container needs.",
    tags={"k8s", "security", "container", "cwe-250"},
)
def privileged_container(ctx: FileContext) -> Iterator[Hit]:
    """``securityContext.privileged: true`` on a container."""
    for _spec, container in _all_containers(ctx):
        security = _security(container)
        entry = security.entry("privileged") if security is not None else None
        if _true(entry) and entry is not None:
            yield _entry_hit(
                entry, f"Container {_name(container)} runs privileged", "privileged: true"
            )


# --- host-namespace ---------------------------------------------------------------------

_HOST_NAMESPACES = {
    "hostNetwork": "the node's network stack",
    "hostPID": "every process on the node",
    "hostIPC": "the node's shared memory",
}


@rule(
    id="k8s/host-namespace",
    severity="error",
    title="Pod shares a host namespace",
    languages=_YAML,
    classes=_CONFIG,
    rationale=(
        "hostNetwork, hostPID and hostIPC put the pod in the node's network, process or IPC "
        "namespace: it can bind node ports and sniff node traffic, see and signal every "
        "process on the node (and read their environment), or read other workloads' shared "
        "memory. Only node-level agents need this, and then deliberately."
    ),
    hint="Remove the host namespace setting; expose ports through a Service instead.",
    tags={"k8s", "security", "container"},
)
def host_namespace(ctx: FileContext) -> Iterator[Hit]:
    """``hostNetwork``, ``hostPID`` or ``hostIPC: true`` in a pod spec."""
    for manifest in _manifests(ctx):
        for spec in _pod_specs(manifest):
            for key, what in _HOST_NAMESPACES.items():
                entry = spec.entry(key)
                if _true(entry) and entry is not None:
                    yield _entry_hit(entry, f"{key}: true shares {what}", f"{key}: true")


# --- cluster-admin-binding --------------------------------------------------------------


@rule(
    id="k8s/cluster-admin-binding",
    severity="error",
    title="cluster-admin bound to a non-system subject",
    languages=_YAML,
    classes=_CONFIG,
    rationale=(
        "A ClusterRoleBinding (or RoleBinding) to the cluster-admin ClusterRole gives its "
        "subjects unrestricted control of the cluster (or namespace): every secret, every "
        "workload, every RBAC rule. Binding it to a user, group or service account is a "
        "standing superuser credential; a compromised pod using that service account owns "
        "the cluster. Kubernetes' own system: subjects are not reported."
    ),
    hint="Bind a role with only the verbs and resources the subject needs.",
    tags={"k8s", "security", "rbac", "cwe-269"},
)
def cluster_admin_binding(ctx: FileContext) -> Iterator[Hit]:
    """``roleRef`` cluster-admin with a subject whose name does not start with ``system:``."""
    for manifest in _manifests(ctx):
        if _scalar(manifest.get("kind")) not in ("ClusterRoleBinding", "RoleBinding"):
            continue
        role_entry = manifest.entry("roleRef")
        role = _map(role_entry.value) if role_entry is not None else None
        if role is None or (_scalar(role.get("name")) or "").strip() != "cluster-admin":
            continue
        if (_scalar(role.get("kind")) or "ClusterRole").strip() != "ClusterRole":
            continue
        subjects = manifest.get("subjects")
        if not isinstance(subjects, YamlSeq) or role_entry is None:
            continue
        for subject in subjects.items:
            if not isinstance(subject, YamlMap):
                continue
            name = (_scalar(subject.get("name")) or "").strip()
            if not name or name.startswith("system:"):
                continue
            kind = (_scalar(subject.get("kind")) or "").strip() or "subject"
            namespace = (_scalar(subject.get("namespace")) or "").strip()
            who = f"{namespace}/{name}" if namespace else name
            at = _first_added(ctx, [(subject.start_line, subject.end_line)]) or _first_added(
                ctx, [(role_entry.key_line, role.end_line)]
            )
            if at is not None:
                yield Hit(
                    at,
                    message=f"cluster-admin bound to {kind} {who}",
                    evidence=f"cluster-admin {kind}:{who}",
                )


# --- privilege-escalation ---------------------------------------------------------------


@rule(
    id="k8s/privilege-escalation",
    severity="warning",
    title="Container allows privilege escalation",
    languages=_YAML,
    classes=_CONFIG,
    rationale=(
        "allowPrivilegeEscalation: true lets a process gain more privileges than its parent "
        "(setuid binaries, file capabilities), so a foothold as an unprivileged user can "
        "become root in the container. The restricted Pod Security Standard requires it to "
        "be false. Only an explicit true is reported."
    ),
    hint="Set allowPrivilegeEscalation: false.",
    tags={"k8s", "security", "container"},
)
def privilege_escalation(ctx: FileContext) -> Iterator[Hit]:
    """``securityContext.allowPrivilegeEscalation: true`` on a container."""
    for _spec, container in _all_containers(ctx):
        security = _security(container)
        entry = security.entry("allowPrivilegeEscalation") if security is not None else None
        if _true(entry) and entry is not None:
            yield _entry_hit(
                entry,
                f"Container {_name(container)} allows privilege escalation",
                "allowPrivilegeEscalation: true",
            )


# --- run-as-root ------------------------------------------------------------------------


def _root_user(security: YamlMap | None) -> YamlEntry | None:
    entry = security.entry("runAsUser") if security is not None else None
    if entry is not None and (_scalar(entry.value) or "").strip() == "0":
        return entry
    return None


@rule(
    id="k8s/run-as-root",
    severity="warning",
    title="Container runs as root",
    languages=_YAML,
    classes=_CONFIG,
    rationale=(
        "runAsUser: 0 runs the container's processes as root. Combined with any kernel or "
        "runtime escape, a mounted host path or a writable service account token, root in "
        "the container is a short step to root on the node. Most images run fine as a "
        "non-root UID; the restricted Pod Security Standard forbids UID 0."
    ),
    hint="Run as a non-root UID (runAsUser: 10001, runAsNonRoot: true).",
    tags={"k8s", "security", "container"},
)
def run_as_root(ctx: FileContext) -> Iterator[Hit]:
    """``runAsUser: 0`` in a pod or container security context."""
    for manifest in _manifests(ctx):
        for spec in _pod_specs(manifest):
            entry = _root_user(_security(spec))
            if entry is not None:
                yield _entry_hit(entry, "Pod runs as root (runAsUser: 0)", "runAsUser: 0")
            for container in _containers(spec):
                entry = _root_user(_security(container))
                if entry is not None:
                    yield _entry_hit(
                        entry,
                        f"Container {_name(container)} runs as root (runAsUser: 0)",
                        "runAsUser: 0",
                    )


# --- host-path-volume -------------------------------------------------------------------


@rule(
    id="k8s/host-path-volume",
    severity="warning",
    title="hostPath volume",
    languages=_YAML,
    classes=_CONFIG,
    rationale=(
        "A hostPath volume mounts a directory of the node into the pod. Writable, it lets "
        "the pod plant files the node runs (/etc, kubelet directories) or read other "
        "workloads' data; /var/run/docker.sock or the containerd socket hands over the node "
        "outright. Node agents need it; applications should use a PersistentVolumeClaim, "
        "a ConfigMap or emptyDir."
    ),
    hint="Use a PersistentVolumeClaim, ConfigMap or emptyDir; if a host path is needed, "
    "mount it readOnly.",
    tags={"k8s", "security", "container"},
)
def host_path_volume(ctx: FileContext) -> Iterator[Hit]:
    """A ``hostPath`` entry in a pod spec's ``volumes``."""
    for manifest in _manifests(ctx):
        for spec in _pod_specs(manifest):
            volumes = spec.get("volumes")
            if not isinstance(volumes, YamlSeq):
                continue
            for volume in volumes.items:
                entry = volume.entry("hostPath") if isinstance(volume, YamlMap) else None
                if entry is None:
                    continue
                host = _map(entry.value)
                path_entry = host.entry("path") if host is not None else None
                path = ((_scalar(path_entry.value) if path_entry else None) or "").strip()
                # The key and the path decide; a type: or readOnly line added later does not.
                ranges = [(entry.key_line, entry.key_line)]
                if path_entry is not None and path_entry.value is not None:
                    ranges.append((path_entry.key_line, path_entry.value.end_line))
                at = _first_added(ctx, ranges)
                if at is not None:
                    yield Hit(
                        at,
                        message=f"hostPath volume {path}" if path else "hostPath volume",
                        evidence=f"hostPath {path}".strip(),
                    )


# --- added-capabilities -----------------------------------------------------------------

_DANGEROUS_CAPABILITIES = frozenset({"SYS_ADMIN", "NET_ADMIN", "ALL"})


@rule(
    id="k8s/added-capabilities",
    severity="warning",
    title="Container adds a powerful Linux capability",
    languages=_YAML,
    classes=_CONFIG,
    rationale=(
        "SYS_ADMIN is close to full root (mounts, namespaces, many escapes), NET_ADMIN lets "
        "the container reconfigure interfaces, routes and firewall rules of its network "
        "namespace (the node's with hostNetwork), and ALL is every capability: a privileged "
        "container in all but name. Other added capabilities are not reported."
    ),
    hint="Add only the narrow capability the process needs (for example NET_BIND_SERVICE).",
    tags={"k8s", "security", "container"},
)
def added_capabilities(ctx: FileContext) -> Iterator[Hit]:
    """``capabilities.add`` with ``SYS_ADMIN``, ``NET_ADMIN`` or ``ALL``."""
    for _spec, container in _all_containers(ctx):
        security = _security(container)
        caps = _map(security.get("capabilities")) if security is not None else None
        added = caps.get("add") if caps is not None else None
        if not isinstance(added, YamlSeq):
            continue
        for item in added.items:
            value = (_scalar(item) or "").strip().upper().removeprefix("CAP_")
            if value in _DANGEROUS_CAPABILITIES and item is not None:
                yield Hit(
                    item.start_line,
                    end_line=item.end_line,
                    message=f"Container {_name(container)} adds {value}",
                    evidence=f"capabilities add {value}",
                )


# --- latest-image -----------------------------------------------------------------------

_TEMPLATE_MARKS = ("{{", "${", "$(", "<", " ")


def _floating(image: str) -> str | None:
    """Why ``image`` floats (``"latest"`` or ``"untagged"``), or ``None`` when pinned."""
    if "@" in image:
        return None  # a digest
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return "untagged"
    tag = last.split(":", 1)[1]
    return "latest" if tag.lower() == "latest" else None


@rule(
    id="k8s/latest-image",
    severity="warning",
    title="Container image without a fixed tag",
    languages=_YAML,
    classes=_CONFIG,
    rationale=(
        "An image with the :latest tag, or with no tag (which means :latest), resolves to "
        "whatever was pushed last: two nodes can run different code under one manifest, a "
        "rollback restores nothing, and a compromised or broken push rolls out on the next "
        "restart. A version tag, or better a digest (@sha256:...), makes the deployment "
        "reproducible. Image values that are templates are not judged."
    ),
    hint="Pin a version tag or a digest (image: nginx:1.27.2 or image: nginx@sha256:...).",
    tags={"k8s", "supply-chain", "container"},
)
def latest_image(ctx: FileContext) -> Iterator[Hit]:
    """A container ``image`` ending in ``:latest`` or with no tag and no digest."""
    for _spec, container in _all_containers(ctx):
        entry = container.entry("image")
        image = (_scalar(entry.value) if entry is not None else None) or ""
        image = image.strip()
        if not image or entry is None or any(mark in image for mark in _TEMPLATE_MARKS):
            continue
        why = _floating(image)
        if why is None:
            continue
        yield _entry_hit(
            entry,
            f"Image {image} uses :latest" if why == "latest" else f"Image {image} has no tag",
            f"image {image}",
        )
