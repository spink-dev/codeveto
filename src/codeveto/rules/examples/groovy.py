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
