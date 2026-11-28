"""Examples for the k8s pack."""

from codeveto.rules.base import bad, good

_POD_HEAD = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: worker\nspec:\n"

_DEPLOYMENT_HEAD = (
    "apiVersion: apps/v1\n"
    "kind: Deployment\n"
    "metadata:\n"
    "  name: api\n"
    "spec:\n"
    "  replicas: 2\n"
    "  selector:\n"
    "    matchLabels:\n"
    "      app: api\n"
    "  template:\n"
    "    metadata:\n"
    "      labels:\n"
    "        app: api\n"
    "    spec:\n"
)

EXAMPLES = {
    "k8s/privileged-container": [
        bad(
            "deploy/worker.yaml",
            _POD_HEAD + "  containers:\n"
            "    - name: worker\n"
            "      image: registry.example.com/worker:1.4.2\n"
            "      securityContext:\n"
            "        privileged: true  # expect\n",
        ),
        bad(
            "k8s/api.yaml",
            _DEPLOYMENT_HEAD + "      initContainers:\n"
            "        - name: sysctl\n"
            "          image: busybox:1.36\n"
            '          command: ["sysctl", "-w", "vm.max_map_count=262144"]\n'
            "          securityContext: {privileged: true}  # expect\n"
            "      containers:\n"
            "        - name: api\n"
            "          image: registry.example.com/api:2.0.1\n",
            note="Init containers count, and flow mappings too.",
        ),
        good(
            "deploy/worker.yaml",
            _POD_HEAD + "  containers:\n"
            "    - name: worker\n"
            "      image: registry.example.com/worker:1.4.2\n"
            "      # privileged: true was needed for the old storage driver\n"
            "      securityContext:\n"
            "        privileged: false\n"
            "        allowPrivilegeEscalation: false\n",
        ),
        good(
            "deploy/config.yaml",
            "apiVersion: v1\n"
            "kind: ConfigMap\n"
            "metadata:\n"
            "  name: examples\n"
            "data:\n"
            "  pod.yaml: |\n"
            "    securityContext:\n"
            "      privileged: true\n",
            note="Text inside a ConfigMap value is data, not a pod spec.",
        ),
    ],
    "k8s/host-namespace": [
        bad(
            "deploy/agent.yaml",
            "apiVersion: apps/v1\n"
            "kind: DaemonSet\n"
            "metadata:\n"
            "  name: node-agent\n"
            "spec:\n"
            "  selector:\n"
            "    matchLabels: {app: node-agent}\n"
            "  template:\n"
            "    metadata:\n"
            "      labels: {app: node-agent}\n"
            "    spec:\n"
            "      hostNetwork: true  # expect\n"
            "      hostPID: true  # expect\n"
            "      containers:\n"
            "        - name: agent\n"
            "          image: registry.example.com/agent:3.2.0\n",
        ),
        bad(
            "deploy/debug.yaml",
            _POD_HEAD + "  hostIPC: true  # expect\n"
            "  containers:\n"
            "    - name: shell\n"
            "      image: busybox:1.36\n",
        ),
        good(
            "deploy/web.yaml",
            _POD_HEAD + "  hostNetwork: false\n"
            "  containers:\n"
            "    - name: web\n"
            "      image: nginx:1.27.2\n"
            "      ports:\n"
            "        - containerPort: 8080\n",
        ),
        good(
            "deploy/values.yaml",
            "# Helm values, not a manifest\nagent:\n  hostNetwork: true\n  hostPID: true\n",
            note="No apiVersion and kind: not a Kubernetes object.",
        ),
    ],
    "k8s/cluster-admin-binding": [
        bad(
            "rbac/ci.yaml",
            "apiVersion: rbac.authorization.k8s.io/v1\n"
            "kind: ClusterRoleBinding\n"
            "metadata:\n"
            "  name: ci-deployer\n"
            "subjects:\n"
            "  - kind: ServiceAccount  # expect\n"
            "    name: deployer\n"
            "    namespace: ci\n"
            "roleRef:\n"
            "  apiGroup: rbac.authorization.k8s.io\n"
            "  kind: ClusterRole\n"
            "  name: cluster-admin\n",
        ),
        bad(
            "rbac/admins.yaml",
            "apiVersion: rbac.authorization.k8s.io/v1\n"
            "kind: ClusterRoleBinding\n"
            "metadata:\n"
            "  name: admins\n"
            "roleRef:\n"
            "  apiGroup: rbac.authorization.k8s.io\n"
            "  kind: ClusterRole\n"
            "  name: cluster-admin\n"
            "subjects:\n"
            "  - kind: Group\n"
            "    name: system:masters\n"
            "  - kind: User  # expect\n"
            "    name: alice@example.com\n",
            old="apiVersion: rbac.authorization.k8s.io/v1\n"
            "kind: ClusterRoleBinding\n"
            "metadata:\n"
            "  name: admins\n"
            "roleRef:\n"
            "  apiGroup: rbac.authorization.k8s.io\n"
            "  kind: ClusterRole\n"
            "  name: cluster-admin\n"
            "subjects:\n"
            "  - kind: Group\n"
            "    name: system:masters\n",
            note="A user added to an existing binding; the system group is not reported.",
        ),
        good(
            "rbac/ci.yaml",
            "apiVersion: rbac.authorization.k8s.io/v1\n"
            "kind: RoleBinding\n"
            "metadata:\n"
            "  name: ci-deployer\n"
            "  namespace: shop\n"
            "subjects:\n"
            "  - kind: ServiceAccount\n"
            "    name: deployer\n"
            "    namespace: ci\n"
            "roleRef:\n"
            "  apiGroup: rbac.authorization.k8s.io\n"
            "  kind: ClusterRole\n"
            "  name: edit\n",
            note="The built-in edit role in one namespace.",
        ),
        good(
            "rbac/system.yaml",
            "apiVersion: rbac.authorization.k8s.io/v1\n"
            "kind: ClusterRoleBinding\n"
            "metadata:\n"
            "  name: cluster-admin\n"
            "roleRef:\n"
            "  apiGroup: rbac.authorization.k8s.io\n"
            "  kind: ClusterRole\n"
            "  name: cluster-admin\n"
            "subjects:\n"
            "  - apiGroup: rbac.authorization.k8s.io\n"
            "    kind: Group\n"
            "    name: system:masters\n",
            note="Kubernetes' own default binding.",
        ),
    ],
    "k8s/privilege-escalation": [
        bad(
            "deploy/worker.yaml",
            _POD_HEAD + "  containers:\n"
            "    - name: worker\n"
            "      image: registry.example.com/worker:1.4.2\n"
            "      securityContext:\n"
            "        allowPrivilegeEscalation: true  # expect\n",
        ),
        bad(
            "k8s/api.yaml",
            _DEPLOYMENT_HEAD + "      containers:\n"
            "        - name: api\n"
            "          image: registry.example.com/api:2.0.1\n"
            "          securityContext:\n"
            "            runAsNonRoot: true\n"
            "            allowPrivilegeEscalation: true  # expect\n",
        ),
        good(
            "deploy/worker.yaml",
            _POD_HEAD + "  containers:\n"
            "    - name: worker\n"
            "      image: registry.example.com/worker:1.4.2\n"
            "      securityContext:\n"
            "        allowPrivilegeEscalation: false\n",
        ),
        good(
            "deploy/worker.yaml",
            _POD_HEAD + "  containers:\n"
            "    - name: worker\n"
            "      image: registry.example.com/worker:1.4.2\n"
            "      env:\n"
            "        - name: ALLOW_PRIVILEGE_ESCALATION\n"
            '          value: "true"\n',
            note="An environment variable is not a security context.",
        ),
    ],
    "k8s/run-as-root": [
        bad(
            "deploy/worker.yaml",
            _POD_HEAD + "  securityContext:\n"
            "    runAsUser: 0  # expect\n"
            "  containers:\n"
            "    - name: worker\n"
            "      image: registry.example.com/worker:1.4.2\n",
        ),
        bad(
            "k8s/api.yaml",
            _DEPLOYMENT_HEAD + "      securityContext:\n"
            "        runAsUser: 10001\n"
            "      containers:\n"
            "        - name: api\n"
            "          image: registry.example.com/api:2.0.1\n"
            "          securityContext:\n"
            "            runAsUser: 0  # expect\n",
            note="A container setting overrides the pod's non-root user.",
        ),
        good(
            "deploy/worker.yaml",
            _POD_HEAD + "  securityContext:\n"
            "    runAsUser: 10001\n"
            "    runAsGroup: 0\n"
            "    runAsNonRoot: true\n"
            "  containers:\n"
            "    - name: worker\n"
            "      image: registry.example.com/worker:1.4.2\n",
            note="GID 0 is the OpenShift convention, not root.",
        ),
        good(
            "deploy/worker.yaml",
            _POD_HEAD + "  containers:\n"
            "    - name: worker\n"
            "      image: registry.example.com/worker:1.4.2\n"
            '      args: ["--uid", "0"]\n',
        ),
    ],
    "k8s/host-path-volume": [
        bad(
            "deploy/builder.yaml",
            _POD_HEAD + "  containers:\n"
            "    - name: builder\n"
            "      image: docker:27.3\n"
            "      volumeMounts:\n"
            "        - name: docker-sock\n"
            "          mountPath: /var/run/docker.sock\n"
            "  volumes:\n"
            "    - name: docker-sock\n"
            "      hostPath:  # expect\n"
            "        path: /var/run/docker.sock\n",
            note="The Docker socket hands over the node.",
        ),
        bad(
            "deploy/logs.yaml",
            _POD_HEAD + "  containers:\n"
            "    - name: shipper\n"
            "      image: registry.example.com/shipper:0.9.1\n"
            "  volumes:\n"
            "    - name: logs\n"
            "      hostPath:\n"
            "        path: /var/log/pods  # expect\n"
            "        type: Directory\n",
            old=_POD_HEAD + "  containers:\n"
            "    - name: shipper\n"
            "      image: registry.example.com/shipper:0.9.1\n"
            "  volumes:\n"
            "    - name: logs\n"
            "      hostPath:\n"
            "        path: /var/log/shipper\n"
            "        type: Directory\n",
            note="A different host directory mounted.",
        ),
        good(
            "deploy/builder.yaml",
            _POD_HEAD + "  containers:\n"
            "    - name: builder\n"
            "      image: registry.example.com/builder:1.0.0\n"
            "  volumes:\n"
            "    - name: cache\n"
            "      emptyDir: {}\n"
            "    - name: data\n"
            "      persistentVolumeClaim:\n"
            "        claimName: builder-data\n",
        ),
        good(
            "deploy/logs.yaml",
            _POD_HEAD + "  containers:\n"
            "    - name: shipper\n"
            "      image: registry.example.com/shipper:0.9.1\n"
            "  volumes:\n"
            "    - name: logs\n"
            "      hostPath:\n"
            "        path: /var/log/pods\n"
            "        type: Directory\n",
            old=_POD_HEAD + "  containers:\n"
            "    - name: shipper\n"
            "      image: registry.example.com/shipper:0.9.0\n"
            "  volumes:\n"
            "    - name: logs\n"
            "      hostPath:\n"
            "        path: /var/log/pods\n"
            "        type: Directory\n",
            note="An existing hostPath volume is not reported again when the image changes.",
        ),
    ],
    "k8s/added-capabilities": [
        bad(
            "deploy/vpn.yaml",
            _POD_HEAD + "  containers:\n"
            "    - name: vpn\n"
            "      image: registry.example.com/vpn:2.6.0\n"
            "      securityContext:\n"
            "        capabilities:\n"
            "          add:\n"
            "            - NET_ADMIN  # expect\n"
            "            - NET_BIND_SERVICE\n",
        ),
        bad(
            "deploy/fuse.yaml",
            _POD_HEAD + "  containers:\n"
            "    - name: fuse\n"
            "      image: registry.example.com/fuse:1.1.0\n"
            "      securityContext:\n"
            '        capabilities: {add: ["CAP_SYS_ADMIN"]}  # expect\n',
        ),
        good(
            "deploy/web.yaml",
            _POD_HEAD + "  containers:\n"
            "    - name: web\n"
            "      image: nginx:1.27.2\n"
            "      securityContext:\n"
            "        capabilities:\n"
            "          drop: [ALL]\n"
            "          add: [NET_BIND_SERVICE]\n",
            note="Dropping ALL is the safe pattern.",
        ),
        good(
            "deploy/web.yaml",
            _POD_HEAD + "  containers:\n"
            "    - name: web\n"
            "      image: nginx:1.27.2\n"
            "      # capabilities: add: [SYS_ADMIN] is not needed any more\n",
        ),
    ],
    "k8s/latest-image": [
        bad(
            "deploy/web.yaml",
            _POD_HEAD + "  containers:\n    - name: web\n      image: nginx:latest  # expect\n",
        ),
        bad(
            "k8s/api.yaml",
            _DEPLOYMENT_HEAD + "      containers:\n"
            "        - name: api\n"
            "          image: registry.example.com:5000/shop/api  # expect\n",
            note="No tag means :latest; the registry port is not a tag.",
        ),
        good(
            "deploy/web.yaml",
            _POD_HEAD + "  containers:\n"
            "    - name: web\n"
            "      image: nginx:1.27.2\n"
            "    - name: proxy\n"
            "      image: registry.example.com/proxy@sha256:" + "0" * 64 + "\n",
            note="A version tag and a digest.",
        ),
        good(
            "deploy/kustomization.yaml",
            "apiVersion: kustomize.config.k8s.io/v1beta1\n"
            "kind: Kustomization\n"
            "resources:\n"
            "  - web.yaml\n"
            "images:\n"
            "  - name: nginx\n"
            "    newTag: 1.27.2\n",
            note="Kustomize image overrides are not container specs.",
        ),
    ],
}
