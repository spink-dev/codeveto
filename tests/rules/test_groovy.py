"""Edge cases of the groovy pack beyond its examples."""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules

REGISTRY = load_rules()
F = FileChange.from_texts
SHELL = "groovy/jenkins-shell-interpolation"
CRED = "groovy/jenkins-credential-interpolation"


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind.startswith("rule")], result.issues
    return result


def _found(text: str, rule: str, path: str = "Jenkinsfile", old: str | None = None) -> list:
    return [
        (f.line, f.severity.value) for f in _review(F(path, old, text)).findings if f.rule == rule
    ]


@pytest.mark.parametrize(
    ("step", "severity"),
    [
        ('sh "deploy ${params.TARGET}"', "error"),
        ('sh "deploy $params.TARGET"', "error"),
        ("sh \"deploy ${params['TARGET']}\"", "error"),
        ("sh \"deploy ${params.get('TARGET')}\"", "error"),
        ('sh("deploy ${params.TARGET}")', "error"),
        ('sh(script: "deploy ${params.TARGET}", returnStdout: true)', "error"),
        ('sh returnStatus: true, script: "deploy ${params.TARGET}"', "error"),
        ('bat "deploy.cmd ${params.TARGET}"', "error"),
        ('powershell "./deploy.ps1 ${params.TARGET}"', "error"),
        ('pwsh "./deploy.ps1 ${params.TARGET}"', "error"),
        ("sh 'deploy ' + params.TARGET", "error"),
        ('steps.sh "deploy ${params.TARGET}"', "error"),
        ('sh "deploy ${env.CHANGE_BRANCH}"', "warning"),
        ('sh "deploy ${BRANCH_NAME}"', "warning"),
        ('sh "deploy ${env.TAG_NAME}"', "warning"),
    ],
)
def test_shell_steps_report_untrusted_values(step: str, severity: str) -> None:
    text = f"node {{\n    {step}\n}}\n"
    assert _found(text, SHELL) == [(2, severity)]


@pytest.mark.parametrize(
    "step",
    [
        "sh 'deploy \"$TARGET\"'",
        "sh '''deploy ${params.TARGET}'''",
        'sh "deploy \\${params.TARGET}"',
        'sh "make BUILD=${env.BUILD_NUMBER} WS=${env.WORKSPACE}"',
        'echo "deploy ${params.TARGET}"',
        'writeFile file: "out/${params.TARGET}.txt", text: "x"',
        'sh(script: "make", returnStatus: params.STRICT)',
        '// sh "deploy ${params.TARGET}"',
        'def msg = "sh ${params.TARGET}"',
        'sh "deploy ${myparams.TARGET} ${config.params}"',
    ],
)
def test_safe_forms_are_quiet(step: str) -> None:
    text = f"node {{\n    {step}\n}}\n"
    assert _found(text, SHELL) == []


def test_declared_parameters_by_bare_name_and_env() -> None:
    text = (
        "pipeline {\n"
        "    parameters {\n"
        "        string(name: 'TARGET', defaultValue: 'staging')\n"
        "        booleanParam(name: 'FORCE', defaultValue: false)\n"
        "    }\n"
        "    stages { stage('d') { steps {\n"
        '        sh "deploy ${TARGET}"\n'
        '        sh "deploy ${env.TARGET}"\n'
        '        sh "deploy --force=${FORCE} --also=${params.FORCE}"\n'
        "    } } }\n"
        "}\n"
    )
    assert _found(text, SHELL) == [(7, "error"), (8, "error")]


def test_one_finding_per_line_at_the_strongest_severity() -> None:
    text = 'node {\n    sh "git push ${env.BRANCH_NAME} ${params.REMOTE}"\n}\n'
    findings = [f for f in _review(F("Jenkinsfile", None, text)).findings if f.rule == SHELL]
    assert [(f.line, f.severity.value) for f in findings] == [(2, "error")]
    assert "params.REMOTE" in findings[0].evidence
    assert "env.BRANCH_NAME" in findings[0].evidence


def test_a_local_params_map_is_a_warning() -> None:
    text = 'def call(Map params) {\n    sh "mvn -B ${params.goal}"\n}\n'
    assert _found(text, SHELL, path="vars/mavenBuild.groovy") == [(2, "warning")]


def test_existing_interpolation_is_not_reported_again() -> None:
    old = 'node {\n    sh "deploy ${params.TARGET}"\n}\n'
    new = 'node {\n    sh  "deploy ${params.TARGET}"\n    echo "done"\n}\n'
    assert _found(new, SHELL, old=old) == []


def test_multiline_script_reports_the_interpolated_line() -> None:
    text = (
        'node {\n    sh """\n        set -e\n        ./release.sh ${params.VERSION}\n    """\n}\n'
    )
    assert _found(text, SHELL) == [(4, "error")]


def test_tainted_locals_name_the_variable_and_its_source() -> None:
    text = (
        "node {\n"
        "    def t = params.TARGET\n"
        '    String u = "x ${t}"\n'
        "    v = t\n"
        "    def b = env.BRANCH_NAME\n"
        '    sh "deploy ${v} $u"\n'
        '    sh "push ${b}"\n'
        "}\n"
    )
    findings = [f for f in _review(F("Jenkinsfile", None, text)).findings if f.rule == SHELL]
    assert [(f.line, f.severity.value) for f in findings] == [(6, "error"), (7, "warning")]
    assert findings[0].evidence == "sh: v (params.TARGET), u (params.TARGET)"
    assert "v (params.TARGET)" in findings[0].message


def test_tainted_locals_follow_at_most_four_hops() -> None:
    chain = "    def a = params.X\n    def b = a\n    def c = b\n    def d = c\n    def e = d\n"
    text = f'node {{\n{chain}    sh "run ${{d}}"\n    sh "run ${{e}}"\n}}\n'
    assert _found(text, SHELL) == [(7, "error")]


@pytest.mark.parametrize(
    "lines",
    [
        '    sh "deploy ${t}"\n    def t = params.TARGET\n',
        "    def t = params.TARGET\n    sh 'deploy $t'\n",
        "    def t = params.TARGET\n    t = 'prod'\n    sh \"deploy ${t}\"\n",
        "    def t = 'prod'\n    sh \"deploy ${t}\"\n",
        "    def ok = params.TARGET == 'prod'\n    sh \"deploy ${ok}\"\n",
        '    def f = flavor(env.BRANCH_NAME)\n    sh "assemble${f}"\n',
        '    def f = params.FORCE\n    sh "deploy ${f}"\n',
    ],
)
def test_untainted_locals_are_quiet(lines: str) -> None:
    text = (
        "pipeline {\n    parameters { booleanParam(name: 'FORCE', defaultValue: false) }\n}\n"
        f"node {{\n{lines}}}\n"
    )
    assert _found(text, SHELL) == []


def test_a_changed_use_of_an_unchanged_assignment_is_reported() -> None:
    old = 'node {\n    def t = params.TARGET\n    sh "echo hi"\n}\n'
    new = 'node {\n    def t = params.TARGET\n    sh "deploy ${t}"\n}\n'
    assert _found(new, SHELL, old=old) == [(3, "error")]


@pytest.mark.parametrize(
    "path", ["build.gradle", "src/test/groovy/DeploySpec.groovy", "src/test/resources/Jenkinsfile"]
)
def test_gradle_and_tests_are_quiet(path: str) -> None:
    text = 'node {\n    sh "deploy ${params.TARGET}"\n}\n'
    assert _found(text, SHELL, path=path) == []


def test_credentials_in_scope_only() -> None:
    text = (
        "node {\n"
        "    withCredentials([sshUserPrivateKey(credentialsId: 'deploy-key',\n"
        "            keyFileVariable: 'KEY_FILE', usernameVariable: 'SSH_USER')]) {\n"
        '        sh "scp -i ${KEY_FILE} dist.tgz ${SSH_USER}@host:/srv"\n'
        '        sh \'scp -i "$KEY_FILE" dist.tgz "$SSH_USER@host:/srv"\'\n'
        "        stage('nested') {\n"
        '            bat "upload.cmd %USER% ${env.SSH_USER}"\n'
        "        }\n"
        "    }\n"
        '    sh "echo ${SSH_USER}"\n'
        "}\n"
    )
    assert _found(text, CRED) == [(4, "error"), (7, "error")]


def test_aws_and_class_style_bindings() -> None:
    text = (
        "node {\n"
        "    withCredentials([[$class: 'AmazonWebServicesCredentialsBinding',\n"
        "            credentialsId: 'aws', accessKeyVariable: 'AWS_KEY',\n"
        "            secretKeyVariable: 'AWS_SECRET']]) {\n"
        '        sh "aws configure set aws_secret_access_key $AWS_SECRET"\n'
        "    }\n"
        "}\n"
    )
    assert _found(text, CRED) == [(5, "error")]


def test_credential_in_echo_or_single_quotes_is_quiet() -> None:
    text = (
        "node {\n"
        "    withCredentials([string(credentialsId: 't', variable: 'TOKEN')]) {\n"
        "        sh 'curl -H \"Authorization: Bearer $TOKEN\" https://api.example.com'\n"
        '        echo "token length ${TOKEN.length()}"\n'
        "    }\n"
        "}\n"
    )
    assert _found(text, CRED) == []
