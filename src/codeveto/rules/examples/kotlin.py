"""Examples for the kotlin pack."""

from codeveto.rules.base import bad, good

EXAMPLES = {
    "kotlin/todo-call": [
        bad(
            "app/src/main/kotlin/com/example/billing/InvoiceService.kt",
            "package com.example.billing\n"
            "\n"
            "class InvoiceService(private val repo: InvoiceRepository) {\n"
            "    fun refund(id: InvoiceId): Refund = TODO()  // expect\n"
            "}\n",
            note="Compiles, then throws NotImplementedError when the refund is requested.",
        ),
        bad(
            "app/src/main/kotlin/com/example/ui/TopicScreen.kt",
            "package com.example.ui\n"
            "\n"
            "fun render(state: TopicUiState): String = when (state) {\n"
            '    TopicUiState.Loading -> "loading"\n'
            "    is TopicUiState.Ready -> state.title\n"
            '    TopicUiState.Error -> TODO("Not yet implemented")  // expect\n'
            "}\n",
            note="The IDE's stub text is an unfinished branch.",
        ),
        bad(
            "app/src/main/kotlin/com/example/platform/Clipboard.kt",
            "package com.example.platform\n"
            "\n"
            'actual fun copy(text: String): Unit = TODO("clipboard is unsupported on this target")  // expect\n',
            note="A TODO with another reason is reported as a warning: usually a deliberate throw.",
        ),
        good(
            "app/src/main/kotlin/com/example/billing/InvoiceService.kt",
            "package com.example.billing\n"
            "\n"
            "class InvoiceService(private val repo: InvoiceRepository) {\n"
            "    // TODO(billing): support partial refunds\n"
            "    fun refund(id: InvoiceId): Refund =\n"
            '        throw UnsupportedOperationException("refunds are handled by support")\n'
            "\n"
            '    val help = "call TODO() later"\n'
            "}\n",
            note="A TODO comment and a string are not calls.",
        ),
        good(
            "app/src/test/kotlin/com/example/billing/FakeInvoiceRepository.kt",
            "package com.example.billing\n"
            "\n"
            "class FakeInvoiceRepository : InvoiceRepository {\n"
            "    override fun find(id: InvoiceId): Invoice? = null\n"
            "    override fun save(invoice: Invoice): Unit = TODO()\n"
            "}\n",
            note="Test code is not reported.",
        ),
    ],
    "kotlin/global-scope": [
        bad(
            "app/src/main/kotlin/com/example/sync/SyncTrigger.kt",
            "package com.example.sync\n"
            "\n"
            "import kotlinx.coroutines.GlobalScope\n"
            "import kotlinx.coroutines.launch\n"
            "\n"
            "class SyncTrigger(private val api: Api) {\n"
            "    fun onLogin() {\n"
            "        GlobalScope.launch { api.sync() }  // expect\n"
            "    }\n"
            "}\n",
            note="The sync keeps running after logout and its failure reaches no parent.",
        ),
        bad(
            "app/src/main/kotlin/com/example/cache/Prefetch.kt",
            "package com.example.cache\n"
            "\n"
            "fun prefetch(keys: List<String>, load: suspend (String) -> Unit) =\n"
            "    keys.map { kotlinx.coroutines.GlobalScope.async { load(it) } }  // expect\n",
        ),
        good(
            "app/src/main/kotlin/com/example/sync/SyncViewModel.kt",
            "package com.example.sync\n"
            "\n"
            "import androidx.lifecycle.ViewModel\n"
            "import androidx.lifecycle.viewModelScope\n"
            "import kotlinx.coroutines.launch\n"
            "\n"
            "class SyncViewModel(private val api: Api) : ViewModel() {\n"
            "    // Not GlobalScope.launch: the sync stops with the screen.\n"
            "    fun onLogin() {\n"
            "        viewModelScope.launch { api.sync() }\n"
            "    }\n"
            "}\n",
        ),
        good(
            "app/src/main/kotlin/com/example/sync/Worker.kt",
            "package com.example.sync\n"
            "\n"
            "import kotlinx.coroutines.CoroutineScope\n"
            "import kotlinx.coroutines.launch\n"
            "\n"
            "class Worker(private val scope: CoroutineScope) {\n"
            '    private val name = "GlobalScope.launch is banned here"\n'
            "    fun start(job: suspend () -> Unit) = scope.launch { job() }\n"
            "}\n",
            note="An injected scope; the string only mentions GlobalScope.",
        ),
    ],
    "kotlin/run-blocking": [
        bad(
            "app/src/main/kotlin/com/example/profile/ProfileRepository.kt",
            "package com.example.profile\n"
            "\n"
            "import kotlinx.coroutines.runBlocking\n"
            "\n"
            "class ProfileRepository(private val api: ProfileApi) {\n"
            "    fun current(): Profile = runBlocking { api.fetchProfile() }  // expect\n"
            "}\n",
            note="Called from the UI thread, this freezes the app for the whole request.",
        ),
        bad(
            "server/src/main/kotlin/com/example/http/Handler.kt",
            "package com.example.http\n"
            "\n"
            "class Handler(private val service: Service) {\n"
            "    fun handle(request: Request): Response {\n"
            "        val body = runBlocking(Dispatchers.IO) {  // expect\n"
            "            service.load(request.id)\n"
            "        }\n"
            "        return Response(body)\n"
            "    }\n"
            "}\n",
        ),
        good(
            "app/src/main/kotlin/com/example/cli/Main.kt",
            "package com.example.cli\n"
            "\n"
            "import kotlinx.coroutines.launch\n"
            "import kotlinx.coroutines.runBlocking\n"
            "\n"
            "fun main() = runBlocking {\n"
            '    launch { println("working") }\n'
            "}\n"
            "\n"
            "object Tool {\n"
            "    @JvmStatic\n"
            "    fun main(args: Array<String>) {\n"
            "        runBlocking { run(args) }\n"
            "    }\n"
            "}\n",
            note="Entry points may block.",
        ),
        good(
            "app/src/test/kotlin/com/example/profile/ProfileRepositoryTest.kt",
            "package com.example.profile\n"
            "\n"
            "import kotlinx.coroutines.runBlocking\n"
            "\n"
            "class ProfileRepositoryTest {\n"
            "    fun loadsProfile() = runBlocking {\n"
            "        check(FakeApi().fetchProfile().name.isNotEmpty())\n"
            "    }\n"
            "}\n",
            note="Test code is not reported.",
        ),
    ],
    "kotlin/empty-catch": [
        bad(
            "app/src/main/kotlin/com/example/settings/Settings.kt",
            "package com.example.settings\n"
            "\n"
            "fun readPort(raw: String): Int {\n"
            "    var port = 8080\n"
            "    try {\n"
            "        port = raw.toInt()\n"
            "    } catch (e: NumberFormatException) {  // expect\n"
            "    }\n"
            "    return port\n"
            "}\n",
            note="A typo in the configuration silently becomes the default port.",
        ),
        bad(
            "app/src/main/kotlin/com/example/files/Cleanup.kt",
            "package com.example.files\n"
            "\n"
            "import java.io.File\n"
            "\n"
            "fun cleanup(dir: File) {\n"
            "    try { dir.deleteRecursively() } catch (t: Throwable) {}  // expect\n"
            "}\n",
        ),
        good(
            "app/src/main/kotlin/com/example/settings/Settings.kt",
            "package com.example.settings\n"
            "\n"
            "fun readPort(raw: String): Int =\n"
            "    try {\n"
            "        raw.toInt()\n"
            "    } catch (e: NumberFormatException) {\n"
            "        8080\n"
            "    }\n"
            "\n"
            "fun closeQuietly(c: AutoCloseable) {\n"
            "    try {\n"
            "        c.close()\n"
            "    } catch (ignored: Exception) {\n"
            "    }\n"
            "}\n",
            note="A catch with a value, and a parameter named ignored.",
        ),
        good(
            "app/src/main/kotlin/com/example/files/Cleanup.kt",
            "package com.example.files\n"
            "\n"
            "import java.io.File\n"
            "\n"
            "fun cleanup(dir: File) {\n"
            "    try {\n"
            "        dir.deleteRecursively()\n"
            "    } catch (e: SecurityException) {\n"
            "        // best effort: the OS cleans the temp dir on reboot\n"
            "    }\n"
            "}\n",
            note="A comment records the decision.",
        ),
    ],
    "kotlin/not-null-assertion": [
        bad(
            "app/src/main/kotlin/com/example/user/Greeting.kt",
            "package com.example.user\n"
            "\n"
            'fun greet(user: User?): String = "Hello, " + user!!.name  // expect\n',
        ),
        bad(
            "app/src/main/kotlin/com/example/user/Lookup.kt",
            "package com.example.user\n"
            "\n"
            "fun email(users: Map<String, User>, id: String): String {\n"
            '    return "${users[id]!!.email}"  // expect\n'
            "}\n",
            note="A !! inside a string template is code.",
        ),
        good(
            "app/src/main/kotlin/com/example/user/Greeting.kt",
            "package com.example.user\n"
            "\n"
            "fun greet(user: User?): String {\n"
            '    val name = user?.name ?: "stranger"\n'
            "    val loud = !!(name.isNotEmpty())\n"
            '    return if (loud) "Hello, $name!!" else "Hello"\n'
            "}\n",
            note="Safe call and elvis; !! in a string and a double negation are not assertions.",
        ),
        good(
            "app/src/test/kotlin/com/example/user/GreetingTest.kt",
            "package com.example.user\n"
            "\n"
            "class GreetingTest {\n"
            "    fun greetsByName() {\n"
            '        val user = findUser("ada")!!\n'
            '        check(greet(user) == "Hello, ada")\n'
            "    }\n"
            "}\n",
            note="Test code is not reported.",
        ),
    ],
}
