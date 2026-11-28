"""Examples for the groovy pack."""

from codeveto.rules.base import bad, good

EXAMPLES = {
    "groovy/jenkins-shell-interpolation": [
        bad(
            "Jenkinsfile",
            "pipeline {\n"
            "    agent any\n"
            "    parameters {\n"
            "        string(name: 'IMAGE_TAG', defaultValue: 'latest', description: 'Tag to deploy')\n"
            "    }\n"
            "    stages {\n"
            "        stage('Deploy') {\n"
            "            steps {\n"
            '                sh "kubectl set image deploy/web web=registry.example.com/web:${params.IMAGE_TAG}"  // expect\n'
            "            }\n"
            "        }\n"
            "    }\n"
            "}\n",
            note="Groovy builds the command before the shell sees it: a tag of `x; rm -rf ~` runs.",
        ),
        bad(
            "jenkins/release.jenkinsfile",
            "node('linux') {\n"
            "    properties([parameters([string(name: 'VERSION', defaultValue: '')])])\n"
            "    stage('Tag') {\n"
            '        sh """\n'
            "            git tag -a v${VERSION} -m 'release'  // expect\n"
            "            git push origin v${VERSION}  // expect\n"
            '        """\n'
            "    }\n"
            "}\n",
            note="A declared parameter used by its bare name is the same value as params.VERSION.",
        ),
        bad(
            "vars/notifyBuild.groovy",
            "def call() {\n    sh \"./scripts/notify.sh '${env.CHANGE_TITLE}'\"  // expect\n}\n",
            note=(
                "A pull request title is chosen by its author; reported as a warning since "
                "only people who can open a pull request control it."
            ),
        ),
        good(
            "Jenkinsfile",
            "pipeline {\n"
            "    agent any\n"
            "    parameters {\n"
            "        string(name: 'IMAGE_TAG', defaultValue: 'latest')\n"
            "        booleanParam(name: 'DRY_RUN', defaultValue: true)\n"
            "    }\n"
            "    stages {\n"
            "        stage('Deploy') {\n"
            "            steps {\n"
            "                sh 'kubectl set image deploy/web \"web=registry.example.com/web:$IMAGE_TAG\"'\n"
            '                sh "./deploy.sh --dry-run=${params.DRY_RUN} --build=${env.BUILD_NUMBER}"\n'
            '                echo "Deploying ${params.IMAGE_TAG}"\n'
            "            }\n"
            "        }\n"
            "    }\n"
            "}\n",
            note=(
                "A single-quoted script lets the shell expand the parameter as data; boolean "
                "parameters, build numbers and echo are not command text."
            ),
        ),
        bad(
            "Jenkinsfile",
            "node {\n"
            "    def target = params.TARGET\n"
            "    stage('Deploy') {\n"
            '        sh "./deploy.sh ${target}"  // expect\n'
            "    }\n"
            "}\n",
            note="A local copy of a parameter is the same text: the alias does not clean it.",
        ),
        bad(
            "vars/release.groovy",
            "def call() {\n"
            "    String version = params.VERSION\n"
            '    def cmd = "git tag v${version}"\n'
            "    sh(cmd)  // expect\n"
            "}\n",
            note="The parameter reaches the step through two locals and a command built as a GString.",
        ),
        good(
            "Jenkinsfile",
            "node {\n"
            '    withEnv(["TARGET=${params.TARGET}"]) {\n'
            "        sh './deploy.sh \"$TARGET\"'\n"
            "    }\n"
            "}\n",
            note="withEnv hands the value to the shell as an environment variable it expands as data.",
        ),
        good(
            "Jenkinsfile",
            "node {\n    def target = 'staging'\n    sh \"./deploy.sh ${target}\"\n}\n",
            note="A local assigned a literal holds text the pipeline author wrote.",
        ),
        good(
            "src/test/resources/pipelines/Jenkinsfile",
            'node {\n    sh "make deploy TAG=${params.TAG}"\n}\n',
            note="Pipeline fixtures under test resources are not checked.",
        ),
    ],
    "groovy/jenkins-credential-interpolation": [
        bad(
            "Jenkinsfile",
            "node {\n"
            "    withCredentials([string(credentialsId: 'npm-token', variable: 'NPM_TOKEN')]) {\n"
            '        sh "npm config set //registry.npmjs.org/:_authToken=${NPM_TOKEN}"  // expect\n'
            "        sh 'npm publish'\n"
            "    }\n"
            "}\n",
            note="The token becomes part of the command line, visible to every process on the agent.",
        ),
        bad(
            "Jenkinsfile",
            "pipeline {\n"
            "    agent any\n"
            "    environment {\n"
            "        REGISTRY = credentials('registry-login')\n"
            "    }\n"
            "    stages {\n"
            "        stage('Push') {\n"
            "            steps {\n"
            '                sh "docker login -u $REGISTRY_USR -p $REGISTRY_PSW registry.example.com"  // expect\n'
            "            }\n"
            "        }\n"
            "    }\n"
            "}\n",
            note="credentials() in an environment block binds NAME, NAME_USR and NAME_PSW.",
        ),
        good(
            "Jenkinsfile",
            "node {\n"
            "    withCredentials([usernamePassword(credentialsId: 'git-push',\n"
            "            usernameVariable: 'GIT_USER', passwordVariable: 'GIT_TOKEN')]) {\n"
            "        sh 'git push \"https://$GIT_USER:$GIT_TOKEN@git.example.com/app.git\" --tags'\n"
            '        echo "pushed as ${env.BUILD_TAG}"\n'
            "    }\n"
            "}\n",
            note="Single quotes: the shell reads the credential from its environment.",
        ),
        good(
            "Jenkinsfile",
            "node {\n"
            "    withCredentials([string(credentialsId: 'api', variable: 'API_TOKEN')]) {\n"
            "        sh 'curl -fsS -H \"Authorization: Bearer $API_TOKEN\" https://api.example.com/ping'\n"
            "    }\n"
            '    sh "echo ${API_TOKEN_HINT}"\n'
            "}\n",
            note="Outside the withCredentials block the name is not bound to the credential.",
        ),
    ],
}
