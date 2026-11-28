import org.example.ci.ReleaseVersion

/**
 * Deploys one service with Helm.
 *
 * Usage from a Jenkinsfile:
 *
 *     deployService(service: 'checkout', namespace: 'shop', chart: 'charts/checkout')
 *
 * Values from the caller are validated here and handed to the shell through
 * withEnv, so the scripts below stay single-quoted: no value is ever spliced
 * into command text by Groovy ("sh \"helm upgrade ${service}\"" is what the
 * pipeline documentation warns about).
 */
def call(Map config = [:]) {
    String service = required(config, 'service')
    String namespace = config.namespace ?: 'default'
    String chart = config.chart ?: "charts/${service}"
    int timeoutMinutes = (config.timeoutMinutes ?: 10) as int

    if (!(service ==~ /[a-z][a-z0-9-]{1,40}/)) {
        error "deployService: invalid service name '${service}'"
    }
    if (!(namespace ==~ /[a-z][a-z0-9-]{1,40}/)) {
        error "deployService: invalid namespace '${namespace}'"
    }

    ReleaseVersion version = ReleaseVersion.fromBuild(env.BUILD_NUMBER as int, env.GIT_COMMIT ?: '')
    echo "Deploying ${service} ${version} to ${namespace}"

    withEnv([
        "DEPLOY_SERVICE=${service}",
        "DEPLOY_NAMESPACE=${namespace}",
        "DEPLOY_CHART=${chart}",
        "DEPLOY_VERSION=${version}",
    ]) {
        withCredentials([usernamePassword(credentialsId: 'helm-repo',
                usernameVariable: 'HELM_USER', passwordVariable: 'HELM_PASSWORD')]) {
            sh '''
                set -eu
                helm registry login registry.example.com --username "$HELM_USER" --password-stdin <<EOF
$HELM_PASSWORD
EOF
            '''
        }

        timeout(time: timeoutMinutes, unit: 'MINUTES') {
            sh '''
                set -eu
                helm upgrade --install "$DEPLOY_SERVICE" "$DEPLOY_CHART" \
                    --namespace "$DEPLOY_NAMESPACE" \
                    --set image.tag="$DEPLOY_VERSION" \
                    --atomic --wait
            '''
        }
    }

    String status = sh(
        script: 'kubectl -n "$DEPLOY_NAMESPACE" rollout status "deploy/$DEPLOY_SERVICE" --timeout=120s',
        returnStatus: true,
    ) == 0 ? 'healthy' : 'degraded'

    currentBuild.description = "${service}: ${status}"
    return status
}

/** Reads a required key from the step's configuration map. */
private static String required(Map config, String key) {
    def value = config[key]
    if (value == null || value.toString().trim().isEmpty()) {
        throw new IllegalArgumentException("deployService: '${key}' is required")
    }
    return value.toString().trim()
}

/** Lists the releases in a namespace, for the rollback input step. */
List<String> releases(String namespace) {
    String out = sh(
        script: 'helm list --short --namespace "$DEPLOY_NAMESPACE"',
        returnStdout: true,
    ).trim()
    return out ? out.readLines() : []
}

/** Rolls a release back to its previous revision after a failed smoke test. */
def rollback(String service) {
    withEnv(["DEPLOY_SERVICE=${service}"]) {
        int code = sh(script: 'helm rollback "$DEPLOY_SERVICE"', returnStatus: true)
        if (code != 0) {
            unstable("rollback of ${service} failed with exit code ${code}")
        }
    }
}
