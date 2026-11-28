"""Edge cases of the k8s pack beyond its examples."""

from __future__ import annotations

from codeveto.engine import CoverageStatus, DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules

REGISTRY = load_rules()
F = FileChange.from_texts
PATH = "deploy/app.yaml"


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind.startswith("rule")], result.issues
    return result


def _pack(text: str, path: str = PATH, old: str | None = None) -> list[tuple[str, int]]:
    return [
        (f.rule, f.line) for f in _review(F(path, old, text)).findings if f.rule.startswith("k8s/")
    ]


POD = (
    "apiVersion: v1\n"
    "kind: Pod\n"
    "metadata:\n"
    "  name: tools\n"
    "spec:\n"
    "  hostNetwork: true\n"
    "  containers:\n"
    "    - name: tools\n"
    "      image: busybox:1.36\n"
    "      securityContext:\n"
    "        privileged: true\n"
)


def test_every_document_of_a_multi_document_file() -> None:
    text = (
        "apiVersion: v1\n"
        "kind: Service\n"
        "metadata:\n"
        "  name: tools\n"
        "spec:\n"
        "  ports: [{port: 80}]\n"
        "---\n" + POD + "---\n" + POD
    )
    assert _pack(text) == [
        ("k8s/host-namespace", 13),
        ("k8s/privileged-container", 18),
        ("k8s/host-namespace", 25),
        ("k8s/privileged-container", 30),
    ]


def test_list_items_and_cron_jobs() -> None:
    text = (
        "apiVersion: v1\n"
        "kind: List\n"
        "items:\n"
        "  - apiVersion: batch/v1\n"
        "    kind: CronJob\n"
        "    metadata: {name: cleanup}\n"
        "    spec:\n"
        '      schedule: "0 3 * * *"\n'
        "      jobTemplate:\n"
        "        spec:\n"
        "          template:\n"
        "            spec:\n"
        "              restartPolicy: OnFailure\n"
        "              containers:\n"
        "                - name: cleanup\n"
        "                  image: registry.example.com/cleanup:latest\n"
    )
    assert _pack(text) == [("k8s/latest-image", 16)]


def test_not_manifests_and_test_fixtures_are_quiet() -> None:
    assert _pack(POD.replace("apiVersion: v1\n", "")) == []
    assert _pack(POD, path="tests/fixtures/privileged-pod.yaml") == []
    assert _pack(POD, path="vendor/charts/pod.yaml") == []


def test_quoted_true_is_a_string() -> None:
    text = POD.replace("hostNetwork: true", 'hostNetwork: "true"').replace(
        "privileged: true", "privileged: 'true'"
    )
    assert _pack(text) == []


def test_unrelated_edit_does_not_report_existing_settings() -> None:
    new = POD.replace("busybox:1.36", "busybox:1.37")
    assert _pack(new, old=POD) == []
    labelled = POD.replace("  name: tools\nspec:", "  name: tools\n  labels: {team: ops}\nspec:")
    assert _pack(labelled, old=POD) == []


def test_helm_templates_are_partial_and_template_images_skipped() -> None:
    template = (
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "metadata:\n"
        "  name: {{ .Release.Name }}\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      containers:\n"
        "        - name: app\n"
        "          image: {{ .Values.image }}\n"
        "{{ toYaml .Values.extra | indent 10 }}\n"
    )
    result = _review(F("charts/app/templates/deployment.yaml", None, template))
    assert [f for f in result.findings if f.rule.startswith("k8s/")] == []
    (coverage,) = result.coverage
    assert coverage.status is CoverageStatus.PARTIAL
    readable = template.replace("{{ toYaml .Values.extra | indent 10 }}\n", "")
    readable = readable.replace("image: {{ .Values.image }}", 'image: "{{ .Values.image }}"')
    assert _pack(readable, path="charts/app/templates/deployment.yaml") == []
    assert _pack(readable.replace('"{{ .Values.image }}"', "${IMAGE}")) == []


def test_cluster_admin_subject_removed_is_quiet() -> None:
    old = (
        "apiVersion: rbac.authorization.k8s.io/v1\n"
        "kind: ClusterRoleBinding\n"
        "metadata:\n"
        "  name: admins\n"
        "subjects:\n"
        "  - kind: User\n"
        "    name: alice\n"
        "  - kind: User\n"
        "    name: bob\n"
        "roleRef:\n"
        "  kind: ClusterRole\n"
        "  name: cluster-admin\n"
        "  apiGroup: rbac.authorization.k8s.io\n"
    )
    new = old.replace("  - kind: User\n    name: bob\n", "")
    assert _pack(new, old=old) == []
    escalated = old.replace("name: cluster-admin", "name: view")
    assert _pack(old, old=escalated) == [
        ("k8s/cluster-admin-binding", 12),
    ]


def test_cluster_admin_role_kind_and_system_subjects() -> None:
    text = (
        "apiVersion: rbac.authorization.k8s.io/v1\n"
        "kind: RoleBinding\n"
        "metadata: {name: local, namespace: shop}\n"
        "subjects:\n"
        "  - kind: User\n"
        "    name: system:kube-scheduler\n"
        "roleRef:\n"
        "  kind: ClusterRole\n"
        "  name: cluster-admin\n"
        "---\n"
        "apiVersion: rbac.authorization.k8s.io/v1\n"
        "kind: RoleBinding\n"
        "metadata: {name: custom, namespace: shop}\n"
        "subjects:\n"
        "  - kind: User\n"
        "    name: carol\n"
        "roleRef:\n"
        "  kind: Role\n"
        "  name: cluster-admin\n"
    )
    assert _pack(text) == []


def test_images() -> None:
    text = (
        "apiVersion: v1\n"
        "kind: Pod\n"
        "metadata: {name: images}\n"
        "spec:\n"
        "  initContainers:\n"
        "    - name: a\n"
        "      image: alpine\n"
        "  containers:\n"
        "    - name: b\n"
        "      image: ghcr.io/acme/app:LATEST\n"
        "    - name: c\n"
        "      image: localhost:5000/app:2.1\n"
        "    - name: d\n"
        "      image: ghcr.io/acme/app:2.1@sha256:" + "a" * 64 + "\n"
    )
    assert _pack(text) == [("k8s/latest-image", 7), ("k8s/latest-image", 10)]


def test_capabilities_and_root() -> None:
    text = (
        "apiVersion: v1\n"
        "kind: Pod\n"
        "metadata: {name: caps}\n"
        "spec:\n"
        "  securityContext: {runAsUser: 1000}\n"
        "  containers:\n"
        "    - name: a\n"
        "      image: busybox:1.36\n"
        "      securityContext:\n"
        '        runAsUser: "0"\n'
        "        capabilities:\n"
        "          add: [all, SYS_PTRACE]\n"
    )
    assert _pack(text) == [("k8s/run-as-root", 10), ("k8s/added-capabilities", 12)]
